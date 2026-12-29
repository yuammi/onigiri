//! Upstream Camoufox GitHub Release discovery, mirror/proxy routing, strict tag/asset
//! filtering, native `asset.digest` + sidecar SHA-256 fallback, and `manifest.json` parsing (`F017`).

use std::time::Duration;

use cfm_domain::kernel_layout::strip_camoufox_release_prefix;
use cfm_domain::models::{ChromiumDialect, EngineKind, TargetOs};
use cfm_domain::{AppError, AppResult, BrandConfig, ErrorCode};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use specta::Type;
use url::Url;

use crate::provider::{
    extract_dotted_quad_version, is_dotted_quad_version, parse_apostate_manifest,
    parse_chromium_major, ApostateAssetManifest, KernelArchiveFormat, KernelProvider,
    KernelProviderKind, ParsedKernelAsset,
};
use crate::{
    build_http_client, classify_reqwest_error, is_reqwest_proxy_auth_error, normalize_sha256_hex,
    parse_firefox_major, parse_sha256_digest, redact_url_for_log, validate_kernel_version,
    KernelArch, KernelPlatform, KernelProxyConfig,
};

pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
pub const ENV_GITHUB_API_BASE: &str = "CFM_GITHUB_API_BASE";

/// Upper bound on auxiliary text/JSON assets (`manifest.json`, `SHA256SUMS`, `.sha256`).
const MAX_AUX_ASSET_BYTES: usize = 1024 * 1024;

fn default_one() -> u32 {
    1
}

/// Optional uBlock Origin metadata embedded inside upstream `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct RemoteKernelUbo {
    pub version: String,
    pub url: String,
    pub sha256: String,
}

/// Backward-compatible alias for [`RemoteKernelUbo`].
pub type KernelManifestUbo = RemoteKernelUbo;

/// Parsed upstream `manifest.json` attached to Camoufox releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct RemoteKernelManifest {
    #[serde(default = "default_one")]
    pub schema: u32,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub source_digest: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default = "default_one")]
    pub interface: u32,
    #[serde(default)]
    pub ubo: Option<RemoteKernelUbo>,
}

/// Normalized kernel release entry ready for UI display and download (Camoufox & Chromium).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct RemoteKernelRelease {
    pub tag_name: String,
    pub version: String,
    /// Firefox major version for Camoufox, or Chromium major version for Chromium kernels.
    pub firefox_major: u32,
    #[serde(default)]
    pub engine_kind: EngineKind,
    #[serde(default)]
    pub dialect: Option<ChromiumDialect>,
    #[serde(default)]
    pub source_repo: Option<String>,
    #[serde(default)]
    pub archive_format: KernelArchiveFormat,
    /// Raw dotted-quad Chromium version (e.g. `155.0.8059.31`) when `engine_kind == Chromium`.
    #[serde(default)]
    pub chromium_version: Option<String>,
    pub prerelease: bool,
    pub published_at: Option<String>,
    pub asset_name: String,
    pub download_url: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub interface_version: u32,
    pub manifest: Option<RemoteKernelManifest>,
    /// Parsed 9-key Apostate `<asset>.manifest.json` sidecar when available.
    #[serde(default)]
    pub apostate_manifest: Option<ApostateAssetManifest>,
}

/// Options controlling upstream release discovery, mirror rewriting, and proxy routing.
#[derive(Debug, Clone)]
pub struct ReleaseFetchOptions {
    pub mirror_url: Option<String>,
    pub proxy: KernelProxyConfig,
    pub platform: KernelPlatform,
    pub include_prereleases: bool,
    pub fetch_manifests: bool,
    /// Optional API base override injected in tests; when `None`, falls back to `CFM_GITHUB_API_BASE`.
    pub api_base_override: Option<String>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for ReleaseFetchOptions {
    fn default() -> Self {
        Self {
            mirror_url: None,
            proxy: KernelProxyConfig::System,
            platform: KernelPlatform::current(),
            include_prereleases: true,
            fetch_manifests: true,
            api_base_override: None,
            connect_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MirrorMode {
    Template,
    SchemeSuffix,
    UrlPrefix,
    BaseUrl,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseDto {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAssetDto>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetDto {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

/// Client for discovering upstream kernel releases from GitHub Releases or mirrors.
#[derive(Debug, Clone)]
pub struct ReleaseClient {
    provider: KernelProvider,
}

impl ReleaseClient {
    /// Creates a Camoufox release client targeting an explicit `owner/repo` string.
    pub fn new(repo: impl Into<String>) -> Self {
        Self::for_provider(KernelProvider::camoufox(repo))
    }

    /// Creates a release client configured for a specific [`KernelProvider`].
    pub fn for_provider(provider: KernelProvider) -> Self {
        Self { provider }
    }

    /// Creates a release client for `engine_kind` and an optional validated `owner/repo` override.
    pub fn for_engine(
        engine_kind: EngineKind,
        source_repo_override: Option<&str>,
    ) -> AppResult<Self> {
        Ok(Self::for_provider(KernelProvider::for_engine(
            engine_kind,
            source_repo_override,
        )?))
    }

    /// Creates a release client targeting `brand.upstream_kernel_repo` (`daijro/camoucat`,
    /// formerly `daijro/camoufox`).
    pub fn for_brand(brand: &BrandConfig) -> Self {
        Self::new(brand.upstream_kernel_repo.clone())
    }

    /// Creates a release client using the compile-time embedded [`BrandConfig`].
    pub fn embedded() -> Self {
        Self::for_brand(BrandConfig::embedded())
    }

    pub fn repo(&self) -> &str {
        self.provider.repo()
    }

    pub fn provider(&self) -> &KernelProvider {
        &self.provider
    }

    /// Fetches and filters kernel releases for the configured provider and requested platform.
    ///
    /// Always queries `/repos/<owner>/<repo>/releases` (never `/releases/latest`) so providers
    /// whose releases are all marked `prerelease: true` (e.g. `aliasmode/aliasmode-chromium`)
    /// are discovered reliably.
    pub async fn fetch_releases(
        &self,
        opts: &ReleaseFetchOptions,
    ) -> AppResult<Vec<RemoteKernelRelease>> {
        let client = build_http_client(
            &opts.proxy,
            opts.connect_timeout,
            Some(opts.request_timeout),
        )?;

        let mirror_raw = opts
            .mirror_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let repo = self.provider.repo();
        let (raw_releases, active_mirror) = if let Some(mirror) = mirror_raw {
            validate_mirror_url(mirror)?;
            let (releases, mode) = self
                .fetch_releases_via_mirror(&client, opts, mirror)
                .await?;
            (releases, Some((mirror, mode)))
        } else {
            let api_base = resolve_api_base(opts.api_base_override.as_deref())?;
            let endpoint = format!("{}/repos/{}/releases", api_base.trim_end_matches('/'), repo);
            let releases = self
                .fetch_release_list(&client, &endpoint, &opts.proxy)
                .await?;
            (releases, None)
        };

        let mut results = Vec::new();
        let allow_prereleases = opts.include_prereleases || self.provider.requires_prereleases();

        for release in raw_releases {
            if release.draft {
                continue;
            }
            if !allow_prereleases && release.prerelease {
                continue;
            }
            if !self.provider.is_valid_tag(&release.tag_name) {
                continue;
            }

            let Some((asset, parsed)) =
                select_platform_asset(&self.provider, &release.assets, opts.platform)
            else {
                continue;
            };

            let download_url = match active_mirror {
                Some((mirror, mode)) => {
                    rewrite_asset_url(&asset.browser_download_url, mirror, mode)
                }
                None => asset.browser_download_url.clone(),
            };

            let api_digest = asset.digest.as_deref().and_then(parse_sha256_digest);

            match self.provider.kind() {
                KernelProviderKind::Camoufox => {
                    let Some(firefox_major) = parse_firefox_major(&parsed.raw_version)
                        .or_else(|| parse_firefox_major(&release.tag_name))
                    else {
                        continue;
                    };

                    // Primary checksum: native GitHub asset `digest` ("sha256:<64-hex>").
                    let mut sha256 = api_digest;
                    // Fallback checksum: `<asset_name>.sha256` or `SHA256SUMS` / `SHA256SUMS.txt`.
                    if sha256.is_none() {
                        sha256 = self
                            .fetch_sidecar_sha256(
                                &client,
                                &release.assets,
                                &asset.name,
                                active_mirror,
                            )
                            .await;
                    }

                    // Optional `manifest.json` (`interface` defaults to 1 if missing or malformed).
                    let manifest = if opts.fetch_manifests {
                        self.fetch_manifest(&client, &release.assets, active_mirror)
                            .await
                    } else {
                        None
                    };
                    let interface_version = manifest.as_ref().map_or(1, |m| m.interface.max(1));

                    results.push(RemoteKernelRelease {
                        tag_name: release.tag_name,
                        version: parsed.raw_version,
                        firefox_major,
                        engine_kind: EngineKind::Camoufox,
                        dialect: None,
                        source_repo: Some(repo.to_string()),
                        archive_format: KernelArchiveFormat::Zip,
                        chromium_version: None,
                        prerelease: release.prerelease,
                        published_at: release.published_at,
                        asset_name: asset.name.clone(),
                        download_url,
                        size_bytes: asset.size,
                        sha256,
                        interface_version,
                        manifest,
                        apostate_manifest: None,
                    });
                }
                KernelProviderKind::Apostate => {
                    let apostate_manifest = if opts.fetch_manifests || api_digest.is_none() {
                        self.fetch_apostate_manifest(
                            &client,
                            &release.assets,
                            &asset.name,
                            active_mirror,
                        )
                        .await
                    } else {
                        None
                    };

                    if let (Some(ref m), Some(ref d)) = (&apostate_manifest, &api_digest) {
                        if m.sha256 != *d {
                            tracing::warn!(
                                asset = %asset.name,
                                repo = %repo,
                                "Apostate .manifest.json sha256 disagrees with GitHub asset digest; skipping release"
                            );
                            continue;
                        }
                    }

                    let mut sha256 = apostate_manifest
                        .as_ref()
                        .map(|m| m.sha256.clone())
                        .or(api_digest);
                    if sha256.is_none() {
                        sha256 = self
                            .fetch_sidecar_sha256(
                                &client,
                                &release.assets,
                                &asset.name,
                                active_mirror,
                            )
                            .await;
                    }

                    let raw_ver = apostate_manifest
                        .as_ref()
                        .map(|m| m.chromium_version.clone())
                        .unwrap_or(parsed.raw_version);

                    let Some(chromium_major) = parse_chromium_major(&raw_ver) else {
                        continue;
                    };
                    let Ok(version) = self
                        .provider
                        .namespace_release_version(&raw_ver, Some(&release.tag_name))
                    else {
                        continue;
                    };
                    let chromium_version = is_dotted_quad_version(&raw_ver)
                        .then(|| raw_ver.clone())
                        .or_else(|| extract_dotted_quad_version(&raw_ver));

                    results.push(RemoteKernelRelease {
                        tag_name: release.tag_name,
                        version,
                        firefox_major: chromium_major,
                        engine_kind: EngineKind::Chromium,
                        dialect: self.provider.dialect(),
                        source_repo: Some(repo.to_string()),
                        archive_format: parsed.format,
                        chromium_version,
                        prerelease: release.prerelease,
                        published_at: release.published_at,
                        asset_name: asset.name.clone(),
                        download_url,
                        size_bytes: asset.size,
                        sha256,
                        interface_version: 1,
                        manifest: None,
                        apostate_manifest,
                    });
                }
                KernelProviderKind::AliasmodeChromium => {
                    let sidecar_sha = self
                        .fetch_sidecar_sha256(&client, &release.assets, &asset.name, active_mirror)
                        .await;

                    if let (Some(ref side), Some(ref d)) = (&sidecar_sha, &api_digest) {
                        if side != d {
                            tracing::warn!(
                                asset = %asset.name,
                                repo = %repo,
                                "SHA256SUMS sidecar disagrees with GitHub asset digest; skipping release"
                            );
                            continue;
                        }
                    }

                    let sha256 = sidecar_sha.or(api_digest);
                    let raw_ver = parsed.raw_version;
                    let Some(chromium_major) = parse_chromium_major(&raw_ver) else {
                        continue;
                    };
                    let Ok(version) = self
                        .provider
                        .namespace_release_version(&raw_ver, Some(&release.tag_name))
                    else {
                        continue;
                    };
                    let chromium_version = is_dotted_quad_version(&raw_ver)
                        .then(|| raw_ver.clone())
                        .or_else(|| extract_dotted_quad_version(&raw_ver));

                    results.push(RemoteKernelRelease {
                        tag_name: release.tag_name,
                        version,
                        firefox_major: chromium_major,
                        engine_kind: EngineKind::Chromium,
                        dialect: self.provider.dialect(),
                        source_repo: Some(repo.to_string()),
                        archive_format: parsed.format,
                        chromium_version,
                        prerelease: release.prerelease,
                        published_at: release.published_at,
                        asset_name: asset.name.clone(),
                        download_url,
                        size_bytes: asset.size,
                        sha256,
                        interface_version: 1,
                        manifest: None,
                        apostate_manifest: None,
                    });
                }
            }
        }

        Ok(results)
    }

    async fn fetch_releases_via_mirror(
        &self,
        client: &reqwest::Client,
        opts: &ReleaseFetchOptions,
        mirror: &str,
    ) -> AppResult<(Vec<GithubReleaseDto>, MirrorMode)> {
        let repo = self.provider.repo();
        let canonical_api = format!("{DEFAULT_GITHUB_API_BASE}/repos/{repo}/releases");
        let candidates = mirror_api_candidates(mirror, repo, &canonical_api);

        let mut last_err: Option<AppError> = None;
        for (idx, (mode, endpoint)) in candidates.iter().enumerate() {
            let has_fallback = idx + 1 < candidates.len();
            match self
                .fetch_release_list_with_status(client, endpoint, &opts.proxy)
                .await
            {
                Ok(releases) => return Ok((releases, *mode)),
                Err((Some(StatusCode::NOT_FOUND), err)) if has_fallback => {
                    tracing::debug!(
                        endpoint = %redact_url_for_log(endpoint),
                        "mirror release endpoint returned 404, trying alternate mirror convention"
                    );
                    last_err = Some(err);
                }
                Err((_, err)) => return Err(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            AppError::new(ErrorCode::KernelReleaseFetchFailed)
                .with_param("source", redact_url_for_log(mirror))
        }))
    }

    async fn fetch_release_list(
        &self,
        client: &reqwest::Client,
        endpoint: &str,
        proxy: &KernelProxyConfig,
    ) -> AppResult<Vec<GithubReleaseDto>> {
        self.fetch_release_list_with_status(client, endpoint, proxy)
            .await
            .map_err(|(_, err)| err)
    }

    async fn fetch_release_list_with_status(
        &self,
        client: &reqwest::Client,
        endpoint: &str,
        proxy: &KernelProxyConfig,
    ) -> Result<Vec<GithubReleaseDto>, (Option<StatusCode>, AppError)> {
        let redacted = redact_url_for_log(endpoint);
        let response = client
            .get(endpoint)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|err| {
                if is_reqwest_proxy_auth_error(&err) {
                    (None, classify_reqwest_error(&err, proxy, &redacted))
                } else {
                    (
                        err.status(),
                        AppError::new(ErrorCode::KernelReleaseFetchFailed)
                            .with_param("source", redacted.clone()),
                    )
                }
            })?;

        let status = response.status();
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            if let KernelProxyConfig::Upstream(up) = proxy {
                return Err((
                    Some(status),
                    AppError::new(ErrorCode::ProxyAuthFailed)
                        .with_param("host", up.host.trim().to_string())
                        .with_param("port", up.port.to_string()),
                ));
            }
        }

        if !status.is_success() {
            return Err((
                Some(status),
                AppError::new(ErrorCode::KernelReleaseFetchFailed).with_param("source", redacted),
            ));
        }

        let releases = response
            .json::<Vec<GithubReleaseDto>>()
            .await
            .map_err(|_| {
                (
                    Some(status),
                    AppError::new(ErrorCode::KernelReleaseFetchFailed)
                        .with_param("source", redacted),
                )
            })?;

        Ok(releases)
    }

    async fn fetch_sidecar_sha256(
        &self,
        client: &reqwest::Client,
        assets: &[GithubAssetDto],
        asset_name: &str,
        active_mirror: Option<(&str, MirrorMode)>,
    ) -> Option<String> {
        let direct_name = format!("{asset_name}.sha256");
        let candidate = assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&direct_name))
            .map(|a| (a, true))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| {
                        a.name.eq_ignore_ascii_case("SHA256SUMS")
                            || a.name.eq_ignore_ascii_case("SHA256SUMS.txt")
                    })
                    .map(|a| (a, false))
            });

        let (sidecar_asset, single_asset_file) = candidate?;
        if sidecar_asset.browser_download_url.trim().is_empty() {
            return None;
        }

        let url = match active_mirror {
            Some((mirror, mode)) => {
                rewrite_asset_url(&sidecar_asset.browser_download_url, mirror, mode)
            }
            None => sidecar_asset.browser_download_url.clone(),
        };

        let body = fetch_bounded_text(client, &url, MAX_AUX_ASSET_BYTES).await?;
        parse_sha256_sidecar(&body, asset_name, single_asset_file)
    }

    async fn fetch_manifest(
        &self,
        client: &reqwest::Client,
        assets: &[GithubAssetDto],
        active_mirror: Option<(&str, MirrorMode)>,
    ) -> Option<RemoteKernelManifest> {
        let manifest_asset = assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case("manifest.json"))?;
        if manifest_asset.browser_download_url.trim().is_empty() {
            return None;
        }

        let url = match active_mirror {
            Some((mirror, mode)) => {
                rewrite_asset_url(&manifest_asset.browser_download_url, mirror, mode)
            }
            None => manifest_asset.browser_download_url.clone(),
        };

        let Some(body) = fetch_bounded_text(client, &url, MAX_AUX_ASSET_BYTES).await else {
            tracing::warn!(
                url = %redact_url_for_log(&url),
                "failed to fetch optional kernel manifest.json; defaulting interface=1"
            );
            return None;
        };

        match serde_json::from_str::<RemoteKernelManifest>(&body) {
            Ok(mut manifest) => {
                if let Some(ubo) = manifest.ubo.as_mut() {
                    if let Some(norm) = normalize_sha256_hex(&ubo.sha256)
                        .or_else(|| parse_sha256_digest(&ubo.sha256))
                    {
                        ubo.sha256 = norm;
                    }
                }
                Some(manifest)
            }
            Err(_) => {
                tracing::warn!(
                    url = %redact_url_for_log(&url),
                    "failed to parse optional kernel manifest.json; defaulting interface=1"
                );
                None
            }
        }
    }

    async fn fetch_apostate_manifest(
        &self,
        client: &reqwest::Client,
        assets: &[GithubAssetDto],
        asset_name: &str,
        active_mirror: Option<(&str, MirrorMode)>,
    ) -> Option<ApostateAssetManifest> {
        let sidecar_name = format!("{asset_name}.manifest.json");
        let manifest_asset = assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&sidecar_name))?;
        if manifest_asset.browser_download_url.trim().is_empty() {
            return None;
        }

        let url = match active_mirror {
            Some((mirror, mode)) => {
                rewrite_asset_url(&manifest_asset.browser_download_url, mirror, mode)
            }
            None => manifest_asset.browser_download_url.clone(),
        };

        let Some(body) = fetch_bounded_text(client, &url, MAX_AUX_ASSET_BYTES).await else {
            tracing::warn!(
                url = %redact_url_for_log(&url),
                "failed to fetch Apostate .manifest.json sidecar; falling back to asset digest"
            );
            return None;
        };

        match parse_apostate_manifest(&body) {
            Ok(parsed) => {
                if parsed.artifact != asset_name {
                    tracing::warn!(
                        expected = %asset_name,
                        actual = %parsed.artifact,
                        "ignoring Apostate .manifest.json with mismatched artifact name"
                    );
                    return None;
                }
                Some(parsed)
            }
            Err(_) => {
                tracing::warn!(
                    url = %redact_url_for_log(&url),
                    "failed to parse Apostate .manifest.json sidecar; falling back to asset digest"
                );
                None
            }
        }
    }
}

fn select_platform_asset<'a>(
    provider: &KernelProvider,
    assets: &'a [GithubAssetDto],
    platform: KernelPlatform,
) -> Option<(&'a GithubAssetDto, ParsedKernelAsset)> {
    let preferred_format = match platform.os {
        TargetOs::Windows => KernelArchiveFormat::Zip,
        TargetOs::Linux | TargetOs::Macos => KernelArchiveFormat::TarZst,
    };

    let mut fallback: Option<(&'a GithubAssetDto, ParsedKernelAsset)> = None;
    for asset in assets {
        if asset.browser_download_url.trim().is_empty() {
            continue;
        }
        let Some(parsed) = provider.parse_asset_name(&asset.name) else {
            continue;
        };
        if parsed.platform != platform {
            continue;
        }
        if parsed.format == preferred_format {
            return Some((asset, parsed));
        }
        if fallback.is_none() {
            fallback = Some((asset, parsed));
        }
    }
    fallback
}

async fn fetch_bounded_text(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Option<String> {
    let mut resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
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

/// Validates a Camoufox browser release tag against `^v\d+\.\d+`.
///
/// Explicitly rejects non-browser asset releases such as `font-bundle-v4` and `font-bundle-v1`.
pub fn is_valid_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let bytes = rest.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == 0 || idx >= bytes.len() || bytes[idx] != b'.' {
        return false;
    }
    idx += 1;
    let minor_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    idx > minor_start
}

/// Parses an upstream Camoufox / Camoucat platform archive filename matching
/// `^(camoucat|camoufox)-(?P<version>.+)-(?P<os>win|lin|mac)\.(?P<arch>x86_64|arm64|i686)\.zip$`.
///
/// Upstream `daijro/camoufox` was renamed to `daijro/camoucat`; releases `>= v159.0-beta.45` use
/// the `camoucat-` prefix while older releases keep `camoufox-`. Both are accepted.
pub fn parse_platform_asset_name(name: &str) -> Option<(String, KernelPlatform)> {
    let inner = strip_camoufox_release_prefix(name)?.strip_suffix(".zip")?;
    let (version, os_arch) = inner.rsplit_once('-')?;
    validate_kernel_version(version).ok()?;
    let (os_str, arch_str) = os_arch.split_once('.')?;

    let os = match os_str {
        "win" => TargetOs::Windows,
        "lin" => TargetOs::Linux,
        "mac" => TargetOs::Macos,
        _ => return None,
    };

    let arch = match arch_str {
        "x86_64" => KernelArch::X86_64,
        "arm64" => KernelArch::Arm64,
        "i686" => KernelArch::I686,
        _ => return None,
    };

    Some((version.to_string(), KernelPlatform { os, arch }))
}

/// Parses a sidecar `.sha256` or `SHA256SUMS` file supporting GNU, BSD, and single-hash formats.
pub fn parse_sha256_sidecar(
    body: &str,
    asset_name: &str,
    single_asset_file: bool,
) -> Option<String> {
    let non_empty_lines: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    for line in &non_empty_lines {
        // BSD format: `SHA256 (<filename>) = <hex>`
        if let Some(rest) = strip_ascii_prefix_ignore_case(line, "SHA256") {
            let rest = rest.trim_start();
            if let Some(after_open) = rest.strip_prefix('(') {
                if let Some((file_part, hash_part)) = after_open.split_once(")=") {
                    if matches_asset_name(file_part.trim(), asset_name) {
                        if let Some(hex) = normalize_sha256_hex(hash_part) {
                            return Some(hex);
                        }
                    }
                } else if let Some((file_part, hash_part)) = after_open.split_once(") =") {
                    if matches_asset_name(file_part.trim(), asset_name) {
                        if let Some(hex) = normalize_sha256_hex(hash_part) {
                            return Some(hex);
                        }
                    }
                }
            }
        }

        // GNU format: `<64-hex>  [*|./]<filename>`
        let mut split = line.splitn(2, char::is_whitespace);
        if let (Some(first), Some(rest)) = (split.next(), split.next()) {
            let maybe_hex = normalize_sha256_hex(first).or_else(|| parse_sha256_digest(first));
            if let Some(hex) = maybe_hex {
                let candidate_name = rest.trim().trim_start_matches('*');
                if matches_asset_name(candidate_name, asset_name) {
                    return Some(hex);
                }
            }
        }
    }

    // Single-hash file (only for `<asset_name>.sha256` when containing a lone digest line).
    if single_asset_file && non_empty_lines.len() == 1 {
        let only = non_empty_lines[0];
        if let Some(hex) = normalize_sha256_hex(only).or_else(|| parse_sha256_digest(only)) {
            return Some(hex);
        }
    }

    None
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if !prefix.is_ascii() {
        return None;
    }
    let head = input.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix.as_bytes()) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn matches_asset_name(candidate: &str, asset_name: &str) -> bool {
    let cleaned = candidate.trim().trim_start_matches("./");
    if cleaned == asset_name {
        return true;
    }
    cleaned
        .rsplit('/')
        .next()
        .is_some_and(|base| base == asset_name)
}

fn resolve_api_base(api_base_override: Option<&str>) -> AppResult<String> {
    if let Some(override_raw) = api_base_override.map(str::trim).filter(|s| !s.is_empty()) {
        validate_http_url(override_raw, "mirror_url")?;
        return Ok(override_raw.to_string());
    }

    if let Ok(env_val) = std::env::var(ENV_GITHUB_API_BASE) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            validate_http_url(trimmed, "mirror_url")?;
            return Ok(trimmed.to_string());
        }
    }

    Ok(DEFAULT_GITHUB_API_BASE.to_string())
}

fn validate_mirror_url(raw: &str) -> AppResult<()> {
    if raw.contains("{url}") {
        let sample = raw.replace("{url}", DEFAULT_GITHUB_API_BASE);
        return validate_http_url(&sample, "mirror_url");
    }
    validate_http_url(raw, "mirror_url")
}

fn validate_http_url(raw: &str, field: &str) -> AppResult<()> {
    let invalid = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "invalid_url")
    };
    let parsed = Url::parse(raw).map_err(|_| invalid())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(invalid());
    }
    Ok(())
}

fn strip_url_scheme(raw: &str) -> &str {
    raw.strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw)
}

fn mirror_api_candidates(
    mirror: &str,
    repo: &str,
    canonical_api: &str,
) -> Vec<(MirrorMode, String)> {
    if mirror.contains("{url}") {
        return vec![(MirrorMode::Template, mirror.replace("{url}", canonical_api))];
    }

    if mirror.ends_with("https://") || mirror.ends_with("http://") {
        return vec![(
            MirrorMode::SchemeSuffix,
            format!("{mirror}{}", strip_url_scheme(canonical_api)),
        )];
    }

    let trimmed = mirror.trim_end_matches('/');
    let prefix_url = format!("{trimmed}/{canonical_api}");
    let base_url = format!("{trimmed}/repos/{repo}/releases");

    if mirror.ends_with('/') {
        vec![
            (MirrorMode::UrlPrefix, prefix_url),
            (MirrorMode::BaseUrl, base_url),
        ]
    } else {
        vec![
            (MirrorMode::BaseUrl, base_url),
            (MirrorMode::UrlPrefix, prefix_url),
        ]
    }
}

fn same_origin(a: &str, b: &str) -> bool {
    let (Ok(ua), Ok(ub)) = (Url::parse(a), Url::parse(b)) else {
        return false;
    };
    ua.scheme() == ub.scheme()
        && ua.host_str() == ub.host_str()
        && ua.port_or_known_default() == ub.port_or_known_default()
}

fn rewrite_asset_url(asset_url: &str, mirror_raw: &str, mode: MirrorMode) -> String {
    // Anti-double-prefix guard: if the asset URL already points to the mirror origin
    // (or already starts with the mirror prefix), return it unchanged.
    if asset_url.starts_with(mirror_raw) {
        return asset_url.to_string();
    }
    if !mirror_raw.contains("{url}") && same_origin(asset_url, mirror_raw) {
        return asset_url.to_string();
    }

    match mode {
        MirrorMode::Template => mirror_raw.replace("{url}", asset_url),
        MirrorMode::SchemeSuffix => {
            format!("{mirror_raw}{}", strip_url_scheme(asset_url))
        }
        MirrorMode::UrlPrefix => {
            format!("{}/{asset_url}", mirror_raw.trim_end_matches('/'))
        }
        MirrorMode::BaseUrl => {
            if let Ok(parsed) = Url::parse(asset_url) {
                let mut rewritten =
                    format!("{}{}", mirror_raw.trim_end_matches('/'), parsed.path());
                if let Some(query) = parsed.query() {
                    rewritten.push('?');
                    rewritten.push_str(query);
                }
                rewritten
            } else {
                asset_url.to_string()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use cfm_domain::models::{ProxyProtocol, ResolvedProxyUpstream};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    use super::*;

    type RouteMap = HashMap<String, (u16, String, String)>;

    async fn spawn_mock_http_server(
        routes: RouteMap,
    ) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");
        let routes = Arc::new(routes);
        let hits = Arc::new(Mutex::new(Vec::new()));
        let hits_clone = Arc::clone(&hits);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = Arc::clone(&routes);
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let path = req_str
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    hits.lock().await.push(path.clone());

                    let (status, content_type, body) =
                        routes.get(&path).cloned().unwrap_or_else(|| {
                            (404, "text/plain".to_string(), "not found".to_string())
                        });
                    let reason = match status {
                        200 => "OK",
                        404 => "Not Found",
                        407 => "Proxy Authentication Required",
                        _ => "Error",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        (format!("http://{addr}"), hits, handle)
    }

    #[test]
    fn tag_and_platform_asset_filtering_rules() {
        assert!(is_valid_release_tag("v159.0-beta.43"));
        assert!(is_valid_release_tag("v156.0.1-beta.36"));
        assert!(is_valid_release_tag("v140.0"));

        assert!(!is_valid_release_tag("font-bundle-v4"));
        assert!(!is_valid_release_tag("font-bundle-v1"));
        assert!(!is_valid_release_tag("159.0-beta.43"));
        assert!(!is_valid_release_tag("v159"));
        assert!(!is_valid_release_tag("v159."));
        assert!(!is_valid_release_tag("v.1"));

        let (ver, plat) = parse_platform_asset_name("camoufox-159.0-beta.43-win.x86_64.zip")
            .expect("valid win asset");
        assert_eq!(ver, "159.0-beta.43");
        assert_eq!(
            plat,
            KernelPlatform::new(TargetOs::Windows, KernelArch::X86_64)
        );

        let (ver, plat) = parse_platform_asset_name("camoufox-156.0.1-beta.36-mac.arm64.zip")
            .expect("valid mac arm64 asset");
        assert_eq!(ver, "156.0.1-beta.36");
        assert_eq!(
            plat,
            KernelPlatform::new(TargetOs::Macos, KernelArch::Arm64)
        );

        assert!(parse_platform_asset_name("fonts-bundle-v4.tar.xz").is_none());
        assert!(parse_platform_asset_name("camoufox-159.0-lin.x86_64.tar.gz").is_none());
        assert!(parse_platform_asset_name("camoufox-../evil-lin.x86_64.zip").is_none());
    }

    #[test]
    fn parses_renamed_camoucat_assets_and_keeps_legacy_camoufox_assets() {
        // Upstream `daijro/camoucat` >= v159.0-beta.45 publishes `camoucat-` archives.
        for (name, ver, os, arch) in [
            (
                "camoucat-159.0-beta.47-win.x86_64.zip",
                "159.0-beta.47",
                TargetOs::Windows,
                KernelArch::X86_64,
            ),
            (
                "camoucat-159.0-beta.47-win.i686.zip",
                "159.0-beta.47",
                TargetOs::Windows,
                KernelArch::I686,
            ),
            (
                "camoucat-159.0-beta.47-lin.x86_64.zip",
                "159.0-beta.47",
                TargetOs::Linux,
                KernelArch::X86_64,
            ),
            (
                "camoucat-159.0-beta.47-lin.arm64.zip",
                "159.0-beta.47",
                TargetOs::Linux,
                KernelArch::Arm64,
            ),
            (
                "camoucat-159.0-beta.47-mac.arm64.zip",
                "159.0-beta.47",
                TargetOs::Macos,
                KernelArch::Arm64,
            ),
            (
                "camoucat-159.0-beta.45-mac.x86_64.zip",
                "159.0-beta.45",
                TargetOs::Macos,
                KernelArch::X86_64,
            ),
            (
                "camoufox-159.0-beta.44-win.x86_64.zip",
                "159.0-beta.44",
                TargetOs::Windows,
                KernelArch::X86_64,
            ),
        ] {
            let (parsed_ver, plat) = parse_platform_asset_name(name).expect(name);
            assert_eq!(parsed_ver, ver, "{name}");
            assert_eq!(plat, KernelPlatform::new(os, arch), "{name}");
        }

        assert!(parse_platform_asset_name("camoucat-159.0-lin.x86_64.tar.gz").is_none());
        assert!(parse_platform_asset_name("camoucat-../evil-lin.x86_64.zip").is_none());
        assert!(parse_platform_asset_name("Camoucat-159.0-beta.47-win.x86_64.zip").is_none());
        assert!(parse_platform_asset_name("camoucatx-159.0-beta.47-win.x86_64.zip").is_none());
    }

    #[test]
    fn legacy_only_prefix_parser_would_drop_camoucat_releases_contract() {
        // Regression contract: the real beta.47 asset set must stay visible. A parser that only
        // accepted `camoufox-` silently dropped every `>= v159.0-beta.45` release.
        let beta47_assets = [
            "camoucat-159.0-beta.47-lin.arm64.zip",
            "camoucat-159.0-beta.47-lin.x86_64.zip",
            "camoucat-159.0-beta.47-mac.arm64.zip",
            "camoucat-159.0-beta.47-mac.x86_64.zip",
            "camoucat-159.0-beta.47-win.i686.zip",
            "camoucat-159.0-beta.47-win.x86_64.zip",
            "manifest.json",
        ];
        let legacy_visible = beta47_assets
            .iter()
            .filter(|n| n.starts_with("camoufox-"))
            .count();
        assert_eq!(legacy_visible, 0);
        let visible = beta47_assets
            .iter()
            .filter_map(|n| parse_platform_asset_name(n))
            .count();
        assert_eq!(visible, 6);
        for os in [TargetOs::Windows, TargetOs::Linux, TargetOs::Macos] {
            for arch in [KernelArch::X86_64, KernelArch::Arm64, KernelArch::I686] {
                let platform = KernelPlatform::new(os, arch);
                let expected = !matches!(
                    (os, arch),
                    (TargetOs::Windows, KernelArch::Arm64)
                        | (TargetOs::Linux, KernelArch::I686)
                        | (TargetOs::Macos, KernelArch::I686)
                );
                let found = beta47_assets
                    .iter()
                    .any(|n| parse_platform_asset_name(n).is_some_and(|(_, p)| p == platform));
                assert_eq!(found, expected, "{os:?} {arch:?}");
            }
        }
    }

    #[test]
    fn sidecar_parser_handles_gnu_bsd_and_single_hash() {
        let digest = "a".repeat(64);
        let upper = "B".repeat(64);
        let asset = "camoufox-159.0-beta.43-lin.x86_64.zip";

        let gnu = format!("{upper}  ./{asset}\n{digest} *other.zip\n");
        assert_eq!(
            parse_sha256_sidecar(&gnu, asset, false),
            Some("b".repeat(64))
        );

        let bsd = format!("SHA256 ({asset}) = {digest}\n");
        assert_eq!(
            parse_sha256_sidecar(&bsd, asset, false),
            Some(digest.clone())
        );

        assert_eq!(
            parse_sha256_sidecar(&upper, asset, true),
            Some("b".repeat(64))
        );
        assert_eq!(parse_sha256_sidecar(&upper, asset, false), None);
        assert_eq!(parse_sha256_sidecar("not-a-hash", asset, true), None);
    }

    #[tokio::test]
    async fn filter_rejects_draft_font_bundle_v1_font_bundle_v4_and_wrong_platform() {
        let digest_upper = "AB".repeat(32);
        let digest_lower = digest_upper.to_ascii_lowercase();
        let ubo_sha = "CD".repeat(32);

        let mut routes = RouteMap::new();
        let manifest_body = serde_json::json!({
            "schema": 1,
            "tag": "v159.0-beta.43",
            "commit": "abc123",
            "interface": 2,
            "ubo": {
                "version": "1.75.4",
                "url": "https://example.invalid/ubo.xpi",
                "sha256": ubo_sha
            }
        })
        .to_string();

        // Placeholder replaced once server URL is known.
        let (base_url, _hits, handle) = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            let _ = addr;
            // Bind actual server dynamically by populating routes via two-phase spawn:
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let base = format!("http://{addr}");

            let releases_json = serde_json::json!([
                {
                    "tag_name": "v160.0-draft.1",
                    "draft": true,
                    "prerelease": true,
                    "assets": [
                        {
                            "name": "camoufox-160.0-draft.1-lin.x86_64.zip",
                            "browser_download_url": format!("{base}/dl/draft.zip"),
                            "size": 100
                        }
                    ]
                },
                {
                    "tag_name": "font-bundle-v4",
                    "draft": false,
                    "prerelease": false,
                    "assets": [
                        {
                            "name": "fonts-bundle-v4.tar.xz",
                            "browser_download_url": format!("{base}/dl/fonts4.tar.xz"),
                            "size": 500
                        }
                    ]
                },
                {
                    "tag_name": "font-bundle-v1",
                    "draft": false,
                    "prerelease": false,
                    "assets": [
                        {
                            "name": "camoufox-152.0.4-beta.31-lin.x86_64.zip",
                            "browser_download_url": format!("{base}/dl/trap-font-bundle.zip"),
                            "size": 999
                        },
                        {
                            "name": "fonts-bundle-v1.tar.xz",
                            "browser_download_url": format!("{base}/dl/fonts1.tar.xz"),
                            "size": 500
                        }
                    ]
                },
                {
                    "tag_name": "v158.0-beta.1",
                    "draft": false,
                    "prerelease": true,
                    "assets": [
                        {
                            "name": "camoufox-158.0-beta.1-win.x86_64.zip",
                            "browser_download_url": format!("{base}/dl/win-only.zip"),
                            "size": 800
                        }
                    ]
                },
                {
                    "tag_name": "v159.0-beta.47",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-13T17:50:00Z",
                    "assets": [
                        {
                            "name": "camoucat-159.0-beta.47-win.x86_64.zip",
                            "browser_download_url": format!("{base}/dl/camoucat-159.0-beta.47-win.x86_64.zip"),
                            "size": 222,
                            "digest": format!("sha256:{}", "ef".repeat(32))
                        },
                        {
                            "name": "camoucat-159.0-beta.47-lin.x86_64.zip",
                            "browser_download_url": format!("{base}/dl/camoucat-159.0-beta.47-lin.x86_64.zip"),
                            "size": 654321,
                            "digest": format!("sha256:{}", "cd".repeat(32))
                        }
                    ]
                },
                {
                    "tag_name": "v159.0-beta.43",
                    "draft": false,
                    "prerelease": true,
                    "published_at": "2026-12-01T00:00:00Z",
                    "assets": [
                        {
                            "name": "camoufox-159.0-beta.43-lin.x86_64.zip",
                            "browser_download_url": format!("{base}/dl/camoufox-159.0-beta.43-lin.x86_64.zip"),
                            "size": 123456,
                            "digest": format!("SHA256:{digest_upper}")
                        },
                        {
                            "name": "manifest.json",
                            "browser_download_url": format!("{base}/dl/manifest.json"),
                            "size": manifest_body.len()
                        }
                    ]
                }
            ])
            .to_string();

            routes.insert(
                "/repos/daijro/camoucat/releases".to_string(),
                (200, "application/json".to_string(), releases_json),
            );
            routes.insert(
                "/dl/manifest.json".to_string(),
                (200, "application/json".to_string(), manifest_body),
            );

            let routes = Arc::new(routes);
            let hits = Arc::new(Mutex::new(Vec::new()));
            let hits_c = Arc::clone(&hits);
            let h = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let routes = Arc::clone(&routes);
                    let hits = Arc::clone(&hits_c);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("")
                            .to_string();
                        hits.lock().await.push(path.clone());
                        let (status, ct, body) = routes.get(&path).cloned().unwrap_or((
                            404,
                            "text/plain".to_string(),
                            "not found".to_string(),
                        ));
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            (base, hits, h)
        };

        let client = ReleaseClient::embedded();
        let opts = ReleaseFetchOptions {
            proxy: KernelProxyConfig::Direct,
            platform: KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
            api_base_override: Some(base_url),
            ..ReleaseFetchOptions::default()
        };

        let releases = client.fetch_releases(&opts).await.expect("fetch succeeds");
        assert_eq!(releases.len(), 2);
        let renamed = releases
            .iter()
            .find(|r| r.tag_name == "v159.0-beta.47")
            .expect("renamed camoucat release stays visible");
        assert_eq!(renamed.version, "159.0-beta.47");
        assert_eq!(renamed.asset_name, "camoucat-159.0-beta.47-lin.x86_64.zip");
        assert_eq!(renamed.sha256.as_deref(), Some("cd".repeat(32).as_str()));
        let rel = releases
            .iter()
            .find(|r| r.tag_name == "v159.0-beta.43")
            .expect("legacy camoufox release stays visible");
        assert_eq!(rel.tag_name, "v159.0-beta.43");
        assert_eq!(rel.version, "159.0-beta.43");
        assert_eq!(rel.firefox_major, 159);
        assert_eq!(rel.sha256.as_deref(), Some(digest_lower.as_str()));
        assert_eq!(rel.interface_version, 2);
        let ubo = rel
            .manifest
            .as_ref()
            .and_then(|m| m.ubo.as_ref())
            .expect("ubo parsed");
        assert_eq!(ubo.version, "1.75.4");
        assert_eq!(ubo.sha256, ubo_sha.to_ascii_lowercase());

        handle.abort();
    }

    #[tokio::test]
    async fn sidecar_sha256_fallback_and_resilient_manifest_defaults() {
        let sidecar_hex = "12".repeat(32);
        let sums_hex = "34".repeat(32);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());

        let releases_json = serde_json::json!([
            {
                "tag_name": "v157.0-beta.1",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "camoufox-157.0-beta.1-lin.x86_64.zip",
                        "browser_download_url": format!("{base}/dl/157.zip"),
                        "size": 1000,
                        "digest": "sha256:bad_short_digest"
                    },
                    {
                        "name": "camoufox-157.0-beta.1-lin.x86_64.zip.sha256",
                        "browser_download_url": format!("{base}/dl/157.zip.sha256"),
                        "size": 65
                    },
                    {
                        "name": "manifest.json",
                        "browser_download_url": format!("{base}/dl/corrupt-manifest.json"),
                        "size": 12
                    }
                ]
            },
            {
                "tag_name": "v156.0.1-beta.32",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "camoufox-156.0.1-beta.32-lin.x86_64.zip",
                        "browser_download_url": format!("{base}/dl/156.zip"),
                        "size": 2000
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": format!("{base}/dl/SHA256SUMS"),
                        "size": 120
                    }
                ]
            }
        ])
        .to_string();

        let mut routes = RouteMap::new();
        routes.insert(
            "/repos/daijro/camoucat/releases".to_string(),
            (200, "application/json".to_string(), releases_json),
        );
        routes.insert(
            "/dl/157.zip.sha256".to_string(),
            (
                200,
                "text/plain".to_string(),
                sidecar_hex.to_ascii_uppercase(),
            ),
        );
        routes.insert(
            "/dl/corrupt-manifest.json".to_string(),
            (
                200,
                "application/json".to_string(),
                "{not valid json".to_string(),
            ),
        );
        routes.insert(
            "/dl/SHA256SUMS".to_string(),
            (
                200,
                "text/plain".to_string(),
                format!("{sums_hex}  camoufox-156.0.1-beta.32-lin.x86_64.zip\n"),
            ),
        );

        let routes = Arc::new(routes);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let path = req_str
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    let (status, ct, body) = routes.get(&path).cloned().unwrap_or((
                        404,
                        "text/plain".to_string(),
                        "not found".to_string(),
                    ));
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client = ReleaseClient::embedded();
        let opts = ReleaseFetchOptions {
            proxy: KernelProxyConfig::Direct,
            platform: KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
            api_base_override: Some(base),
            ..ReleaseFetchOptions::default()
        };

        let releases = client.fetch_releases(&opts).await.expect("fetch succeeds");
        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].sha256.as_deref(), Some(sidecar_hex.as_str()));
        assert_eq!(releases[0].interface_version, 1);
        assert!(releases[0].manifest.is_none());

        assert_eq!(releases[1].sha256.as_deref(), Some(sums_hex.as_str()));
        assert_eq!(releases[1].interface_version, 1);
        assert!(releases[1].manifest.is_none());

        handle.abort();
    }

    #[tokio::test]
    async fn mirror_base_url_prefix_template_and_anti_double_prefix() {
        let external_dl =
            "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-lin.x86_64.zip";
        let releases_json = serde_json::json!([
            {
                "tag_name": "v159.0-beta.43",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "camoufox-159.0-beta.43-lin.x86_64.zip",
                        "browser_download_url": external_dl,
                        "size": 100
                    }
                ]
            }
        ])
        .to_string();

        let mut routes = RouteMap::new();
        routes.insert(
            "/api/repos/daijro/camoucat/releases".to_string(),
            (200, "application/json".to_string(), releases_json.clone()),
        );
        routes.insert(
            "/ghproxy/https://api.github.com/repos/daijro/camoucat/releases".to_string(),
            (200, "application/json".to_string(), releases_json.clone()),
        );
        routes.insert(
            "/tpl?u=https://api.github.com/repos/daijro/camoucat/releases".to_string(),
            (200, "application/json".to_string(), releases_json),
        );

        let (base_url, _hits, handle) = spawn_mock_http_server(routes).await;
        let client = ReleaseClient::embedded();

        // 1. Base-URL mirror (no trailing slash)
        let res_base = client
            .fetch_releases(&ReleaseFetchOptions {
                mirror_url: Some(format!("{base_url}/api")),
                proxy: KernelProxyConfig::Direct,
                platform: KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
                fetch_manifests: false,
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect("base mirror succeeds");
        assert_eq!(
            res_base[0].download_url,
            format!("{base_url}/api/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-lin.x86_64.zip")
        );

        // 2. URL-prefix mirror (trailing slash)
        let res_prefix = client
            .fetch_releases(&ReleaseFetchOptions {
                mirror_url: Some(format!("{base_url}/ghproxy/")),
                proxy: KernelProxyConfig::Direct,
                platform: KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
                fetch_manifests: false,
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect("prefix mirror succeeds");
        assert_eq!(
            res_prefix[0].download_url,
            format!("{base_url}/ghproxy/{external_dl}")
        );

        // 3. Fallback from no-trailing-slash to URL-prefix on 404
        let res_fallback = client
            .fetch_releases(&ReleaseFetchOptions {
                mirror_url: Some(format!("{base_url}/ghproxy")),
                proxy: KernelProxyConfig::Direct,
                platform: KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
                fetch_manifests: false,
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect("fallback from 404 to prefix succeeds");
        assert_eq!(
            res_fallback[0].download_url,
            format!("{base_url}/ghproxy/{external_dl}")
        );

        // 4. Template `{url}` mirror
        let res_tpl = client
            .fetch_releases(&ReleaseFetchOptions {
                mirror_url: Some(format!("{base_url}/tpl?u={{url}}")),
                proxy: KernelProxyConfig::Direct,
                platform: KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
                fetch_manifests: false,
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect("template mirror succeeds");
        assert_eq!(
            res_tpl[0].download_url,
            format!("{base_url}/tpl?u={external_dl}")
        );

        // 5. Anti-double-prefix guard for same-origin URLs
        let same_origin_asset = format!("{base_url}/local/file.zip");
        assert_eq!(
            rewrite_asset_url(
                &same_origin_asset,
                &format!("{base_url}/ghproxy/"),
                MirrorMode::UrlPrefix
            ),
            same_origin_asset
        );

        // 6. Invalid mirror URL rejected with ValidationFailed
        let err = client
            .fetch_releases(&ReleaseFetchOptions {
                mirror_url: Some("ftp://invalid.example.com".to_string()),
                proxy: KernelProxyConfig::Direct,
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect_err("ftp mirror must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);

        handle.abort();
    }

    #[tokio::test]
    async fn release_fetch_routes_through_upstream_http_proxy_and_maps_407() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let Ok((mut stream, _)) = proxy_listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let client = ReleaseClient::embedded();
        let err = client
            .fetch_releases(&ReleaseFetchOptions {
                api_base_override: Some("http://mock-github.invalid".to_string()),
                proxy: KernelProxyConfig::Upstream(ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: proxy_addr.ip().to_string(),
                    port: proxy_addr.port(),
                    username: Some("alice".to_string()),
                    password: Some("SUPER_SECRET_407_PW".to_string()),
                }),
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect_err("407 must fail with ProxyAuthFailed");

        assert_eq!(err.code, ErrorCode::ProxyAuthFailed);
        assert_eq!(
            err.params.get("port").map(String::as_str),
            Some(proxy_addr.port().to_string().as_str())
        );
        let serialized = serde_json::to_string(&err).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_407_PW"));

        handle.abort();
    }

    #[test]
    fn sidecar_parser_handles_multibyte_utf8_lines_without_panicking() {
        let asset = "camoufox-159.0-beta.43-lin.x86_64.zip";
        let valid_hex = "ab".repeat(32);

        for evil in [
            "sha256：aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "🔥🔥🔥",
            "中文测试",
            "a中文test",
            "\u{FEFF}中文测试",
            "\u{FEFF}a中文测试",
        ] {
            assert_eq!(parse_sha256_sidecar(evil, asset, true), None);
            assert_eq!(parse_sha256_sidecar(evil, asset, false), None);

            // A malformed UTF-8 line preceding a valid GNU checksum line MUST be skipped cleanly.
            let mixed = format!("{evil}\n{valid_hex}  {asset}\n");
            assert_eq!(
                parse_sha256_sidecar(&mixed, asset, false),
                Some(valid_hex.clone())
            );
        }
    }

    #[tokio::test]
    async fn fetch_releases_degrades_cleanly_on_multibyte_utf8_digest_ubo_and_sidecar() {
        let valid_sums_hex = "ef".repeat(32);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());

        let releases_json = serde_json::json!([
            {
                "tag_name": "v159.0-beta.43",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "camoufox-159.0-beta.43-lin.x86_64.zip",
                        "browser_download_url": format!("{base}/dl/159.zip"),
                        "size": 1000,
                        "digest": "sha256：aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": format!("{base}/dl/SHA256SUMS"),
                        "size": 120
                    },
                    {
                        "name": "manifest.json",
                        "browser_download_url": format!("{base}/dl/manifest.json"),
                        "size": 120
                    }
                ]
            },
            {
                "tag_name": "v158.0-beta.1",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "camoufox-158.0-beta.1-lin.x86_64.zip",
                        "browser_download_url": format!("{base}/dl/158.zip"),
                        "size": 1000,
                        "digest": "🔥🔥🔥"
                    }
                ]
            }
        ])
        .to_string();

        let manifest_body = serde_json::json!({
            "schema": 1,
            "tag": "v159.0-beta.43",
            "interface": 2,
            "ubo": {
                "version": "1.75.4",
                "url": "https://example.invalid/ubo.xpi",
                "sha256": "🔥🔥🔥"
            }
        })
        .to_string();

        let sums_body = format!(
            "a中文test\n\u{FEFF}中文测试\n中文测试\n{valid_sums_hex}  camoufox-159.0-beta.43-lin.x86_64.zip\n"
        );

        let mut routes = RouteMap::new();
        routes.insert(
            "/repos/daijro/camoucat/releases".to_string(),
            (200, "application/json".to_string(), releases_json),
        );
        routes.insert(
            "/dl/manifest.json".to_string(),
            (200, "application/json".to_string(), manifest_body),
        );
        routes.insert(
            "/dl/SHA256SUMS".to_string(),
            (200, "text/plain; charset=utf-8".to_string(), sums_body),
        );

        let routes = Arc::new(routes);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let path = req_str
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    let (status, ct, body) = routes.get(&path).cloned().unwrap_or((
                        404,
                        "text/plain".to_string(),
                        "not found".to_string(),
                    ));
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client = ReleaseClient::embedded();
        let releases = client
            .fetch_releases(&ReleaseFetchOptions {
                proxy: KernelProxyConfig::Direct,
                platform: KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
                api_base_override: Some(base),
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect("multibyte UTF-8 remote payloads must not panic");

        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].tag_name, "v159.0-beta.43");
        assert_eq!(releases[0].sha256.as_deref(), Some(valid_sums_hex.as_str()));
        assert_eq!(releases[0].interface_version, 2);
        assert_eq!(
            releases[0]
                .manifest
                .as_ref()
                .and_then(|m| m.ubo.as_ref())
                .map(|u| u.sha256.as_str()),
            Some("🔥🔥🔥")
        );

        assert_eq!(releases[1].tag_name, "v158.0-beta.1");
        assert_eq!(releases[1].sha256, None);

        handle.abort();
    }

    #[tokio::test]
    async fn apostate_release_discovery_parses_integer_manifest_falls_back_to_digest_and_skips_conflicts(
    ) {
        let valid_sha = "8e55e44fb7f58619461e1d42a947446dcc08a2b46493c420c8e62ae27ab9c7e5";
        let fallback_sha = "11".repeat(32);
        let conflict_sha = "22".repeat(32);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());

        let manifest_ok = serde_json::json!({
            "artifact": "apostate-155.0.8059.31-windows-x64.zip",
            "build_manifest_sha256": "df68ada76489f53eb8d30d71d514ad2363deaa82e123cbcf4a0c2828814db00c",
            "catalogue_version": 2u64,
            "chromium_version": "155.0.8059.31",
            "package_version": "0.5.1",
            "patch_series_sha256": "f3bcb2c53a57f1c3a7da3b101fa4824ca20032a8a5b8cac93b6d51537ab7c7d7",
            "platform": "windows-x64",
            "sha256": valid_sha,
            "source_revision": "13c20998f1f0bdb257ea035bd4fadad37872ed2d"
        })
        .to_string();

        // Malformed manifest with string catalogue_version -> falls back to GitHub API digest.
        let manifest_bad_type = serde_json::json!({
            "artifact": "apostate-154.0.7000.1-windows-x64.zip",
            "build_manifest_sha256": "aa",
            "catalogue_version": "2",
            "chromium_version": "154.0.7000.1",
            "package_version": "0.5.0",
            "patch_series_sha256": "bb",
            "platform": "windows-x64",
            "sha256": conflict_sha,
            "source_revision": "cc"
        })
        .to_string();

        // Valid manifest whose sha256 conflicts with GitHub API digest -> release skipped.
        let manifest_conflict = serde_json::json!({
            "artifact": "apostate-153.0.6000.9-windows-x64.zip",
            "build_manifest_sha256": "aa",
            "catalogue_version": 2u64,
            "chromium_version": "153.0.6000.9",
            "package_version": "0.4.9",
            "patch_series_sha256": "bb",
            "platform": "windows-x64",
            "sha256": conflict_sha,
            "source_revision": "cc"
        })
        .to_string();

        let releases_json = serde_json::json!([
            {
                "tag_name": "v0.5.1",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-09-30T10:00:00Z",
                "assets": [
                    {
                        "name": "apostate-155.0.8059.31-windows-x64.zip",
                        "browser_download_url": format!("{base}/dl/v0.5.1.zip"),
                        "size": 189699453u64,
                        "digest": format!("sha256:{valid_sha}")
                    },
                    {
                        "name": "apostate-155.0.8059.31-windows-x64.zip.manifest.json",
                        "browser_download_url": format!("{base}/dl/v0.5.1.manifest.json"),
                        "size": 479u64
                    }
                ]
            },
            {
                "tag_name": "v0.5.0",
                "draft": false,
                "prerelease": false,
                "assets": [
                    {
                        "name": "apostate-154.0.7000.1-windows-x64.zip",
                        "browser_download_url": format!("{base}/dl/v0.5.0.zip"),
                        "size": 1000u64,
                        "digest": format!("sha256:{fallback_sha}")
                    },
                    {
                        "name": "apostate-154.0.7000.1-windows-x64.zip.manifest.json",
                        "browser_download_url": format!("{base}/dl/v0.5.0.manifest.json"),
                        "size": 300u64
                    }
                ]
            },
            {
                "tag_name": "v0.4.9",
                "draft": false,
                "prerelease": false,
                "assets": [
                    {
                        "name": "apostate-153.0.6000.9-windows-x64.zip",
                        "browser_download_url": format!("{base}/dl/v0.4.9.zip"),
                        "size": 1000u64,
                        "digest": format!("sha256:{fallback_sha}")
                    },
                    {
                        "name": "apostate-153.0.6000.9-windows-x64.zip.manifest.json",
                        "browser_download_url": format!("{base}/dl/v0.4.9.manifest.json"),
                        "size": 300u64
                    }
                ]
            },
            {
                "tag_name": "non-version-tag",
                "draft": false,
                "prerelease": false,
                "assets": []
            }
        ])
        .to_string();

        let mut routes: RouteMap = HashMap::new();
        routes.insert(
            "/repos/heretic-tech/apostate/releases".to_string(),
            (200, "application/json".to_string(), releases_json),
        );
        routes.insert(
            "/dl/v0.5.1.manifest.json".to_string(),
            (200, "application/json".to_string(), manifest_ok),
        );
        routes.insert(
            "/dl/v0.5.0.manifest.json".to_string(),
            (200, "application/json".to_string(), manifest_bad_type),
        );
        routes.insert(
            "/dl/v0.4.9.manifest.json".to_string(),
            (200, "application/json".to_string(), manifest_conflict),
        );

        let routes = Arc::new(routes);
        let hits = Arc::new(Mutex::new(Vec::<String>::new()));
        let hits_clone = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = Arc::clone(&routes);
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let path = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    hits.lock().await.push(path.clone());
                    let (status, ct, body) = routes.get(&path).cloned().unwrap_or((
                        404,
                        "text/plain".to_string(),
                        "not found".to_string(),
                    ));
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client = ReleaseClient::for_engine(EngineKind::Chromium, None).unwrap();
        let releases = client
            .fetch_releases(&ReleaseFetchOptions {
                proxy: KernelProxyConfig::Direct,
                platform: KernelPlatform::new(TargetOs::Windows, KernelArch::X86_64),
                api_base_override: Some(base),
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect("apostate releases fetch cleanly");

        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].version, "apostate-155.0.8059.31-v0.5.1");
        assert_eq!(releases[0].tag_name, "v0.5.1");
        assert_eq!(
            releases[0].published_at.as_deref(),
            Some("2026-09-30T10:00:00Z")
        );
        assert_eq!(releases[0].firefox_major, 155);
        assert_eq!(releases[0].engine_kind, EngineKind::Chromium);
        assert_eq!(releases[0].dialect, Some(ChromiumDialect::Apostate));
        assert_eq!(
            releases[0].source_repo.as_deref(),
            Some("heretic-tech/apostate")
        );
        assert_eq!(releases[0].archive_format, KernelArchiveFormat::Zip);
        assert_eq!(
            releases[0].chromium_version.as_deref(),
            Some("155.0.8059.31")
        );
        assert_eq!(releases[0].sha256.as_deref(), Some(valid_sha));
        assert_eq!(
            releases[0]
                .apostate_manifest
                .as_ref()
                .map(|m| m.catalogue_version),
            Some(2)
        );

        // v0.5.0 fell back cleanly to GitHub API digest after rejecting string catalogue_version.
        assert_eq!(releases[1].version, "apostate-154.0.7000.1-v0.5.0");
        assert_eq!(releases[1].tag_name, "v0.5.0");
        assert_eq!(releases[1].firefox_major, 154);
        assert_eq!(releases[1].apostate_manifest, None);
        assert_eq!(releases[1].sha256.as_deref(), Some(fallback_sha.as_str()));

        let recorded_hits = hits.lock().await.clone();
        assert!(recorded_hits.contains(&"/repos/heretic-tech/apostate/releases".to_string()));
        assert!(!recorded_hits.iter().any(|h| h.contains("/releases/latest")));

        handle.abort();
    }

    #[tokio::test]
    async fn aliasmode_forces_prerelease_inclusion_and_verifies_sha256sums_plus_digest() {
        let sum_only_sha = "aa".repeat(32);
        let both_match_sha = "bb".repeat(32);
        let conflict_sha = "cc".repeat(32);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());

        let sums_body = format!(
            "{sum_only_sha}  aliasmode-chromium-155.0.8059.31-macos-x64.tar.zst\n\
             {both_match_sha} *aliasmode-chromium-155.0.8059.30-macos-x64.zip\n\
             {conflict_sha}  aliasmode-chromium-155.0.8059.29-macos-x64.tar.zst\n"
        );

        let releases_json = serde_json::json!([
            {
                "tag_name": "v0.5.1-am1",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "aliasmode-chromium-155.0.8059.31-macos-x64.zip",
                        "browser_download_url": format!("{base}/dl/am31.zip"),
                        "size": 900u64
                    },
                    {
                        "name": "aliasmode-chromium-155.0.8059.31-macos-x64.tar.zst",
                        "browser_download_url": format!("{base}/dl/am31.tar.zst"),
                        "size": 700u64
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": format!("{base}/dl/SHA256SUMS.txt"),
                        "size": sums_body.len() as u64
                    }
                ]
            },
            {
                "tag_name": "v0.5.0-am1",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "aliasmode-chromium-155.0.8059.30-macos-x64.zip",
                        "browser_download_url": format!("{base}/dl/am30.zip"),
                        "size": 850u64,
                        "digest": format!("sha256:{both_match_sha}")
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": format!("{base}/dl/SHA256SUMS.txt"),
                        "size": sums_body.len() as u64
                    }
                ]
            },
            {
                "tag_name": "v0.4.9-am1",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "aliasmode-chromium-155.0.8059.29-macos-x64.tar.zst",
                        "browser_download_url": format!("{base}/dl/am29.tar.zst"),
                        "size": 800u64,
                        "digest": format!("sha256:{both_match_sha}")
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": format!("{base}/dl/SHA256SUMS.txt"),
                        "size": sums_body.len() as u64
                    }
                ]
            }
        ])
        .to_string();

        let mut routes: RouteMap = HashMap::new();
        routes.insert(
            "/repos/aliasmode/aliasmode-chromium/releases".to_string(),
            (200, "application/json".to_string(), releases_json),
        );
        routes.insert(
            "/dl/SHA256SUMS.txt".to_string(),
            (200, "text/plain".to_string(), sums_body),
        );

        let routes = Arc::new(routes);
        let hits = Arc::new(Mutex::new(Vec::<String>::new()));
        let hits_clone = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = Arc::clone(&routes);
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let path = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    hits.lock().await.push(path.clone());
                    let (status, ct, body) = routes.get(&path).cloned().unwrap_or((
                        404,
                        "text/plain".to_string(),
                        "not found".to_string(),
                    ));
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client =
            ReleaseClient::for_engine(EngineKind::Chromium, Some("aliasmode/aliasmode-chromium"))
                .unwrap();
        // Explicitly set include_prereleases: false — AliasMode MUST still return prereleases!
        let releases = client
            .fetch_releases(&ReleaseFetchOptions {
                proxy: KernelProxyConfig::Direct,
                platform: KernelPlatform::new(TargetOs::Macos, KernelArch::X86_64),
                include_prereleases: false,
                api_base_override: Some(base),
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect("aliasmode prereleases must be discovered");

        assert_eq!(releases.len(), 2);
        // On macOS/Linux, .tar.zst is preferred over .zip when both exist.
        assert_eq!(releases[0].version, "aliasmode-155.0.8059.31-v0.5.1-am1");
        assert_eq!(releases[0].archive_format, KernelArchiveFormat::TarZst);
        assert_eq!(releases[0].firefox_major, 155);
        assert!(releases[0].prerelease);
        assert_eq!(releases[0].sha256.as_deref(), Some(sum_only_sha.as_str()));
        assert_eq!(
            releases[0].source_repo.as_deref(),
            Some("aliasmode/aliasmode-chromium")
        );

        assert_eq!(releases[1].version, "aliasmode-155.0.8059.30-v0.5.0-am1");
        assert_eq!(releases[1].archive_format, KernelArchiveFormat::Zip);
        assert_eq!(releases[1].sha256.as_deref(), Some(both_match_sha.as_str()));

        let recorded_hits = hits.lock().await.clone();
        assert!(recorded_hits.contains(&"/repos/aliasmode/aliasmode-chromium/releases".to_string()));
        assert!(!recorded_hits.iter().any(|h| h.contains("/releases/latest")));

        handle.abort();
    }

    #[tokio::test]
    async fn apostate_same_chromium_version_patch_releases_get_distinct_version_keys() {
        let sha_051 = "8e".repeat(32);
        let sha_050 = "4e".repeat(32);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());

        let releases_json = serde_json::json!([
            {
                "tag_name": "v0.5.1",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-10-05T08:00:00Z",
                "assets": [
                    {
                        "name": "apostate-155.0.8059.31-windows-x64.zip",
                        "browser_download_url": format!("{base}/dl/v0.5.1.zip"),
                        "size": 190_000_000u64,
                        "digest": format!("sha256:{sha_051}")
                    }
                ]
            },
            {
                "tag_name": "v0.5.0",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-09-28T12:30:00Z",
                "assets": [
                    {
                        "name": "apostate-155.0.8059.31-windows-x64.zip",
                        "browser_download_url": format!("{base}/dl/v0.5.0.zip"),
                        "size": 189_500_000u64,
                        "digest": format!("sha256:{sha_050}")
                    }
                ]
            }
        ])
        .to_string();

        let body_arc = Arc::new(releases_json);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let body = Arc::clone(&body_arc);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client = ReleaseClient::for_engine(EngineKind::Chromium, None).unwrap();
        let releases = client
            .fetch_releases(&ReleaseFetchOptions {
                proxy: KernelProxyConfig::Direct,
                platform: KernelPlatform::new(TargetOs::Windows, KernelArch::X86_64),
                api_base_override: Some(base),
                ..ReleaseFetchOptions::default()
            })
            .await
            .expect("both patch releases should load");

        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].version, "apostate-155.0.8059.31-v0.5.1");
        assert_eq!(releases[0].sha256.as_deref(), Some(sha_051.as_str()));
        assert_eq!(
            releases[0].published_at.as_deref(),
            Some("2026-10-05T08:00:00Z")
        );
        assert_eq!(releases[1].version, "apostate-155.0.8059.31-v0.5.0");
        assert_eq!(releases[1].sha256.as_deref(), Some(sha_050.as_str()));
        assert_eq!(
            releases[1].published_at.as_deref(),
            Some("2026-09-28T12:30:00Z")
        );
        assert_ne!(releases[0].version, releases[1].version);

        handle.abort();
    }
}
