//! Dual-layer local and remote GeoIP resolver:
//! - Layer 1: Local user-imported MaxMind MMDB (`<DATA_ROOT>/geoip/geoip.mmdb`) via `maxminddb 0.33`.
//! - Layer 2: Multi-endpoint exit-IP GeoIP JSON fallback routed strictly through the target proxy.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_storage::DataRootPaths;
use maxminddb::{geoip2, MaxMindDbError, Reader, WithinOptions};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use specta::Type;
use url::Url;
use uuid::Uuid;

/// Comma-separated environment override for proxy-routed GeoIP echo endpoints.
pub const ENV_GEOIP_ENDPOINTS: &str = "CFM_GEOIP_ENDPOINTS";

/// Default public GeoIP JSON endpoints queried strictly through the target proxy.
pub const DEFAULT_GEOIP_ENDPOINTS: &[&str] = &[
    "https://ipwho.is/",
    "https://ipinfo.io/json",
    "https://ipapi.co/json/",
];

const MAX_MMDB_IMPORT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MMDB_VALIDATION_SAMPLES: usize = 32;
const GEOIP_MMDB_REL_PATH: &str = "geoip/geoip.mmdb";

/// Origin of resolved GeoIP metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum GeoIpSource {
    LocalMmdb,
    RemoteFallback,
    Merged,
}

/// Availability and metadata status of `<DATA_ROOT>/geoip/geoip.mmdb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct GeoIpStatus {
    pub available: bool,
    pub rel_path: Option<String>,
    pub file_size_bytes: Option<u64>,
    pub database_type: Option<String>,
    pub build_epoch: Option<u64>,
    pub ip_version: Option<u16>,
}

/// Resolved exit IP and GeoIP attributes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct GeoIpInfo {
    pub exit_ip: String,
    pub country: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub source: GeoIpSource,
}

/// Local MMDB lookup result for a single IP address.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalGeoIp {
    pub country: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// Parsed response from a proxy-routed remote exit-IP / GeoIP JSON endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteGeoIpPayload {
    pub exit_ip: IpAddr,
    pub country: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

struct CachedMmdb {
    file_len: u64,
    modified: Option<SystemTime>,
    reader: Arc<Reader<Vec<u8>>>,
}

/// Dual-layer GeoIP resolver managing local `<DATA_ROOT>/geoip/geoip.mmdb` and
/// parsing proxy-routed remote GeoIP fallback responses.
///
/// SECURITY INVARIANT: `GeoIpResolver` NEVER creates a direct/unproxied HTTP client.
pub struct GeoIpResolver {
    paths: DataRootPaths,
    endpoints_override: Option<Vec<String>>,
    cached_reader: RwLock<Option<CachedMmdb>>,
}

impl GeoIpResolver {
    pub fn new(paths: DataRootPaths) -> Self {
        Self {
            paths,
            endpoints_override: None,
            cached_reader: RwLock::new(None),
        }
    }

    /// Creates a resolver with explicit endpoints (ideal for race-free tests without
    /// mutating process-global environment variables).
    pub fn with_endpoints(paths: DataRootPaths, endpoints: Vec<String>) -> Self {
        Self {
            paths,
            endpoints_override: Some(endpoints),
            cached_reader: RwLock::new(None),
        }
    }

    pub fn paths(&self) -> &DataRootPaths {
        &self.paths
    }

    /// Resolves effective GeoIP probe endpoints in priority order:
    /// injectable override > `CFM_GEOIP_ENDPOINTS` env var > [`DEFAULT_GEOIP_ENDPOINTS`].
    pub fn effective_endpoints(&self) -> Vec<String> {
        if let Some(ref custom) = self.endpoints_override {
            let filtered = filter_valid_http_endpoints(custom.iter().map(String::as_str));
            if !filtered.is_empty() {
                return filtered;
            }
        }

        if let Ok(env_val) = std::env::var(ENV_GEOIP_ENDPOINTS) {
            let filtered = filter_valid_http_endpoints(env_val.split(','));
            if !filtered.is_empty() {
                return filtered;
            }
        }

        DEFAULT_GEOIP_ENDPOINTS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }

    /// Inspects `<DATA_ROOT>/geoip/geoip.mmdb`, enforcing symlink containment and returning
    /// its parsed metadata if present and valid.
    pub fn get_geoip_status(&self) -> AppResult<GeoIpStatus> {
        let geoip_dir = self.paths.geoip_dir();
        if let Ok(dir_meta) = fs::symlink_metadata(&geoip_dir) {
            if dir_meta.file_type().is_symlink() {
                return Err(outside_data_root_error());
            }
            if self.paths.to_relative_path(&geoip_dir)? != "geoip" {
                return Err(outside_data_root_error());
            }
        }

        let mmdb_path = self.paths.geoip_mmdb_path();
        let meta = match fs::symlink_metadata(&mmdb_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(unavailable_status()),
            Err(_) => {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "stat_geoip_mmdb")
                    .with_param("path", GEOIP_MMDB_REL_PATH));
            }
        };

        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(outside_data_root_error());
        }
        let rel = self.paths.to_relative_path(&mmdb_path)?;
        if rel != GEOIP_MMDB_REL_PATH {
            return Err(outside_data_root_error());
        }

        match self.load_or_refresh_reader(&mmdb_path, meta.len(), meta.modified().ok()) {
            Ok(Some(reader)) => Ok(status_from_reader(&reader, meta.len())),
            Ok(None) => Ok(unavailable_status()),
            Err(_) => {
                tracing::warn!(
                    path = GEOIP_MMDB_REL_PATH,
                    "existing geoip.mmdb is unreadable or corrupt; reporting unavailable"
                );
                Ok(unavailable_status())
            }
        }
    }

    /// Validates a user-provided `.mmdb` file with `maxminddb 0.33` and atomically installs it
    /// to `<DATA_ROOT>/geoip/geoip.mmdb` with strict symlink containment.
    pub fn import_geoip_mmdb(&self, src_path: &Path) -> AppResult<GeoIpStatus> {
        let src_meta = fs::metadata(src_path).map_err(|_| {
            AppError::new(ErrorCode::GeoIpLookupFailed).with_param("reason", "mmdb_not_found")
        })?;
        if !src_meta.is_file() || src_meta.len() == 0 || src_meta.len() > MAX_MMDB_IMPORT_BYTES {
            return Err(AppError::new(ErrorCode::GeoIpLookupFailed)
                .with_param("reason", "invalid_mmdb_file"));
        }

        // Enforce strict symlink containment on `<DATA_ROOT>/geoip` and `<DATA_ROOT>/geoip/geoip.mmdb`.
        let geoip_dir = ensure_safe_geoip_dir(&self.paths)?;
        let dest_path = self.paths.geoip_mmdb_path();

        let dest_exists = match fs::symlink_metadata(&dest_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(outside_data_root_error());
                }
                true
            }
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(_) => {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "stat_geoip_mmdb")
                    .with_param("path", GEOIP_MMDB_REL_PATH));
            }
        };
        if self.paths.to_relative_path(&dest_path)? != GEOIP_MMDB_REL_PATH {
            return Err(outside_data_root_error());
        }

        let same_file = if dest_exists {
            match (fs::canonicalize(src_path), fs::canonicalize(&dest_path)) {
                (Ok(a), Ok(b)) => a == b,
                _ => false,
            }
        } else {
            false
        };

        let validated_reader = if same_file {
            open_and_validate_mmdb(&dest_path)?
        } else {
            // Eliminate TOCTOU: stream-copy into a unique staged temp file under `<DATA_ROOT>/geoip`
            // while strictly enforcing `MAX_MMDB_IMPORT_BYTES`, sync & close, validate the staged
            // file directly, and ONLY on `Ok(reader)` atomically rename to `dest_path`.
            let tmp_path = geoip_dir.join(format!(".geoip.mmdb.tmp.{}", Uuid::new_v4()));
            let copy_res: AppResult<()> = (|| {
                let mut reader_file = File::open(src_path).map_err(|_| {
                    AppError::new(ErrorCode::GeoIpLookupFailed)
                        .with_param("reason", "mmdb_not_found")
                })?;
                let mut writer_file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&tmp_path)
                    .map_err(|_| {
                        AppError::new(ErrorCode::IoError)
                            .with_param("operation", "import_geoip_mmdb")
                            .with_param("path", GEOIP_MMDB_REL_PATH)
                    })?;

                let mut buf = [0u8; 64 * 1024];
                let mut written: u64 = 0;
                loop {
                    let n = reader_file.read(&mut buf).map_err(|_| {
                        AppError::new(ErrorCode::IoError)
                            .with_param("operation", "import_geoip_mmdb")
                            .with_param("path", GEOIP_MMDB_REL_PATH)
                    })?;
                    if n == 0 {
                        break;
                    }
                    written = written.saturating_add(n as u64);
                    if written > MAX_MMDB_IMPORT_BYTES {
                        return Err(AppError::new(ErrorCode::GeoIpLookupFailed)
                            .with_param("reason", "invalid_mmdb_file"));
                    }
                    writer_file.write_all(&buf[..n]).map_err(|_| {
                        AppError::new(ErrorCode::IoError)
                            .with_param("operation", "import_geoip_mmdb")
                            .with_param("path", GEOIP_MMDB_REL_PATH)
                    })?;
                }
                if written == 0 {
                    return Err(AppError::new(ErrorCode::GeoIpLookupFailed)
                        .with_param("reason", "invalid_mmdb_file"));
                }
                writer_file.flush().map_err(|_| {
                    AppError::new(ErrorCode::IoError)
                        .with_param("operation", "import_geoip_mmdb")
                        .with_param("path", GEOIP_MMDB_REL_PATH)
                })?;
                writer_file.sync_all().map_err(|_| {
                    AppError::new(ErrorCode::IoError)
                        .with_param("operation", "import_geoip_mmdb")
                        .with_param("path", GEOIP_MMDB_REL_PATH)
                })?;
                drop(writer_file);
                Ok(())
            })();

            if let Err(err) = copy_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }

            let reader = match open_and_validate_mmdb(&tmp_path) {
                Ok(r) => r,
                Err(err) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err);
                }
            };

            if fs::rename(&tmp_path, &dest_path).is_err() {
                let _ = fs::remove_file(&tmp_path);
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "import_geoip_mmdb")
                    .with_param("path", GEOIP_MMDB_REL_PATH));
            }
            reader
        };

        let final_meta = fs::symlink_metadata(&dest_path).map_err(|_| {
            AppError::new(ErrorCode::IoError)
                .with_param("operation", "stat_geoip_mmdb")
                .with_param("path", GEOIP_MMDB_REL_PATH)
        })?;
        let reader_arc = Arc::new(validated_reader);
        let status = status_from_reader(&reader_arc, final_meta.len());

        if let Ok(mut guard) = self.cached_reader.write() {
            *guard = Some(CachedMmdb {
                file_len: final_meta.len(),
                modified: final_meta.modified().ok(),
                reader: reader_arc,
            });
        }

        Ok(status)
    }

    /// Looks up an IP address in `<DATA_ROOT>/geoip/geoip.mmdb` if installed and valid.
    ///
    /// Gracefully returns `Ok(None)` when the `.mmdb` is absent, corrupt, does not contain `ip`,
    /// or when looking up an IPv6 address in an IPv4-only MMDB (`MaxMindDbError::InvalidInput`).
    pub fn lookup_local(&self, ip: IpAddr) -> AppResult<Option<LocalGeoIp>> {
        let mmdb_path = self.paths.geoip_mmdb_path();
        let meta = match fs::symlink_metadata(&mmdb_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => meta,
            _ => return Ok(None),
        };
        if self.paths.to_relative_path(&mmdb_path).ok().as_deref() != Some(GEOIP_MMDB_REL_PATH) {
            return Ok(None);
        }

        let Ok(Some(reader)) =
            self.load_or_refresh_reader(&mmdb_path, meta.len(), meta.modified().ok())
        else {
            return Ok(None);
        };

        let lookup = match reader.lookup(ip) {
            Ok(res) => res,
            // CRITICAL: IPv6 lookup in an IPv4-only MMDB returns InvalidInput -> graceful fallback!
            Err(MaxMindDbError::InvalidInput { .. }) => return Ok(None),
            Err(err) => {
                tracing::warn!(
                    path = GEOIP_MMDB_REL_PATH,
                    error = %err,
                    "local MMDB lookup error; gracefully degrading to remote GeoIP fallback"
                );
                return Ok(None);
            }
        };

        let decoded: Option<geoip2::City<'_>> = match lookup.decode() {
            Ok(city) => city,
            Err(err) => {
                tracing::warn!(
                    path = GEOIP_MMDB_REL_PATH,
                    error = %err,
                    "local MMDB record failed City schema decode; gracefully degrading to remote GeoIP fallback"
                );
                return Ok(None);
            }
        };

        let Some(city) = decoded else {
            return Ok(None);
        };

        let country = city
            .country
            .iso_code
            .or(city.registered_country.iso_code)
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        let city_name = city
            .city
            .names
            .english
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let timezone = city
            .location
            .time_zone
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let latitude = city.location.latitude.filter(|v| is_valid_lat(*v));
        let longitude = city.location.longitude.filter(|v| is_valid_lon(*v));

        if country.is_none()
            && city_name.is_none()
            && timezone.is_none()
            && latitude.is_none()
            && longitude.is_none()
        {
            return Ok(None);
        }

        Ok(Some(LocalGeoIp {
            country,
            city: city_name,
            timezone,
            latitude,
            longitude,
        }))
    }

    fn load_or_refresh_reader(
        &self,
        path: &Path,
        file_len: u64,
        modified: Option<SystemTime>,
    ) -> AppResult<Option<Arc<Reader<Vec<u8>>>>> {
        if file_len == 0 || file_len > MAX_MMDB_IMPORT_BYTES {
            tracing::warn!(
                path = GEOIP_MMDB_REL_PATH,
                file_size_bytes = file_len,
                max_bytes = MAX_MMDB_IMPORT_BYTES,
                "existing geoip.mmdb size out of bounds; skipping load for graceful fallback"
            );
            if let Ok(mut guard) = self.cached_reader.write() {
                *guard = None;
            }
            return Ok(None);
        }

        if let Ok(guard) = self.cached_reader.read() {
            if let Some(ref cached) = *guard {
                if cached.file_len == file_len && cached.modified == modified {
                    return Ok(Some(Arc::clone(&cached.reader)));
                }
            }
        }

        match open_mmdb_for_lookup(path) {
            Ok(reader) => {
                let reader = Arc::new(reader);
                if let Ok(mut guard) = self.cached_reader.write() {
                    *guard = Some(CachedMmdb {
                        file_len,
                        modified,
                        reader: Arc::clone(&reader),
                    });
                }
                Ok(Some(reader))
            }
            Err(err) => {
                if let Ok(mut guard) = self.cached_reader.write() {
                    *guard = None;
                }
                Err(err)
            }
        }
    }
}

/// Parses heterogeneous GeoIP JSON payloads (`ipwho.is`, `ipinfo.io`, `ipapi.co`, `ip-api.com`,
/// and custom mock schemas) as well as plain-text IP echo responses.
pub fn parse_remote_geoip_body(body: &str) -> Option<RemoteGeoIpPayload> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
        if obj.get("success") == Some(&Value::Bool(false))
            || obj.get("error") == Some(&Value::Bool(true))
            || obj
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("fail"))
        {
            return None;
        }

        let ip_raw = first_non_empty_str(&obj, &["ip", "query", "ip_address", "origin"])?;
        let first_ip = ip_raw.split(',').next()?.trim();
        let exit_ip = first_ip.parse::<IpAddr>().ok()?;

        let country = first_non_empty_str(&obj, &["country_code", "countryCode", "country_iso"])
            .or_else(|| first_non_empty_str(&obj, &["country"]))
            .map(|c| c.to_ascii_uppercase());

        let city = first_non_empty_str(&obj, &["city"]);

        let timezone = extract_timezone(&obj);

        let (mut latitude, mut longitude) = (
            extract_f64(&obj, &["latitude", "lat"]).filter(|v| is_valid_lat(*v)),
            extract_f64(&obj, &["longitude", "lon", "lng"]).filter(|v| is_valid_lon(*v)),
        );

        if latitude.is_none() || longitude.is_none() {
            if let Some(loc) = first_non_empty_str(&obj, &["loc"]) {
                if let Some((lat_s, lon_s)) = loc.split_once(',') {
                    if let (Ok(lat), Ok(lon)) =
                        (lat_s.trim().parse::<f64>(), lon_s.trim().parse::<f64>())
                    {
                        if is_valid_lat(lat) && is_valid_lon(lon) {
                            latitude = latitude.or(Some(lat));
                            longitude = longitude.or(Some(lon));
                        }
                    }
                }
            }
        }

        return Some(RemoteGeoIpPayload {
            exit_ip,
            country,
            city,
            timezone,
            latitude,
            longitude,
        });
    }

    // Fallback: plain-text IP echo (e.g. "203.0.113.42\n").
    let exit_ip = trimmed.parse::<IpAddr>().ok()?;
    Some(RemoteGeoIpPayload {
        exit_ip,
        country: None,
        city: None,
        timezone: None,
        latitude: None,
        longitude: None,
    })
}

/// Merges Layer 1 (`LocalGeoIp`) and Layer 2 (`RemoteGeoIpPayload`) preferring local MMDB fields
/// and filling any missing fields from remote JSON fallback.
pub fn merge_geoip(local: Option<LocalGeoIp>, remote: RemoteGeoIpPayload) -> GeoIpInfo {
    let exit_ip = remote.exit_ip.to_string();
    match local {
        Some(loc) => {
            let used_remote_country = loc.country.is_none() && remote.country.is_some();
            let used_remote_city = loc.city.is_none() && remote.city.is_some();
            let used_remote_tz = loc.timezone.is_none() && remote.timezone.is_some();
            let used_remote_lat = loc.latitude.is_none() && remote.latitude.is_some();
            let used_remote_lon = loc.longitude.is_none() && remote.longitude.is_some();
            let used_any_remote = used_remote_country
                || used_remote_city
                || used_remote_tz
                || used_remote_lat
                || used_remote_lon;

            GeoIpInfo {
                exit_ip,
                country: loc.country.or(remote.country),
                city: loc.city.or(remote.city),
                timezone: loc.timezone.or(remote.timezone),
                latitude: loc.latitude.or(remote.latitude),
                longitude: loc.longitude.or(remote.longitude),
                source: if used_any_remote {
                    GeoIpSource::Merged
                } else {
                    GeoIpSource::LocalMmdb
                },
            }
        }
        None => GeoIpInfo {
            exit_ip,
            country: remote.country,
            city: remote.city,
            timezone: remote.timezone,
            latitude: remote.latitude,
            longitude: remote.longitude,
            source: GeoIpSource::RemoteFallback,
        },
    }
}

fn filter_valid_http_endpoints<'a, I>(iter: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    iter.into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter(|s| {
            Url::parse(s)
                .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        })
        .map(str::to_string)
        .collect()
}

fn first_non_empty_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(Value::String(s)) = obj.get(*key) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_timezone(obj: &serde_json::Map<String, Value>) -> Option<String> {
    for key in ["timezone", "time_zone", "tz"] {
        match obj.get(key) {
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
            Some(Value::Object(nested)) => {
                if let Some(id) = first_non_empty_str(nested, &["id", "name"]) {
                    return Some(id);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_f64(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<f64> {
    for key in keys {
        match obj.get(*key) {
            Some(Value::Number(n)) => {
                if let Some(v) = n.as_f64() {
                    return Some(v);
                }
            }
            Some(Value::String(s)) => {
                if let Ok(v) = s.trim().parse::<f64>() {
                    return Some(v);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_valid_lat(v: f64) -> bool {
    v.is_finite() && (-90.0..=90.0).contains(&v)
}

fn is_valid_lon(v: f64) -> bool {
    v.is_finite() && (-180.0..=180.0).contains(&v)
}

fn unavailable_status() -> GeoIpStatus {
    GeoIpStatus {
        available: false,
        rel_path: None,
        file_size_bytes: None,
        database_type: None,
        build_epoch: None,
        ip_version: None,
    }
}

fn status_from_reader(reader: &Reader<Vec<u8>>, file_size_bytes: u64) -> GeoIpStatus {
    let md = reader.metadata();
    GeoIpStatus {
        available: true,
        rel_path: Some(GEOIP_MMDB_REL_PATH.to_string()),
        file_size_bytes: Some(file_size_bytes),
        database_type: Some(md.database_type.clone()),
        build_epoch: Some(md.build_epoch),
        ip_version: Some(md.ip_version),
    }
}

fn is_non_geoip_database_type(db_type: &str) -> bool {
    let lower = db_type.trim().to_ascii_lowercase();
    if lower.contains("connection-type")
        || lower.contains("connection_type")
        || lower.contains("connectiontype")
        || lower.contains("anonymous")
        || lower.contains("domain")
    {
        return true;
    }

    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if matches!(token, "asn" | "isp" | "tor") {
            return true;
        }
    }

    lower.contains("asn") || lower.ends_with("isp") || lower.starts_with("tor")
}

fn city_has_geoip_field(city: &geoip2::City<'_>) -> bool {
    city.country
        .iso_code
        .or(city.registered_country.iso_code)
        .is_some_and(|s| !s.trim().is_empty())
        || city
            .city
            .names
            .english
            .is_some_and(|s| !s.trim().is_empty())
        || city
            .location
            .time_zone
            .is_some_and(|s| !s.trim().is_empty())
        || city.location.latitude.is_some_and(is_valid_lat)
        || city.location.longitude.is_some_and(is_valid_lon)
}

fn read_bounded_mmdb_bytes(path: &Path) -> AppResult<Vec<u8>> {
    let invalid =
        || AppError::new(ErrorCode::GeoIpLookupFailed).with_param("reason", "invalid_mmdb");

    let file = File::open(path).map_err(|_| invalid())?;
    let meta = file.metadata().map_err(|_| invalid())?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_MMDB_IMPORT_BYTES {
        return Err(invalid());
    }

    let mut bytes = Vec::with_capacity(meta.len().min(4 * 1024 * 1024) as usize);
    let mut limited = file.take(MAX_MMDB_IMPORT_BYTES.saturating_add(1));
    limited.read_to_end(&mut bytes).map_err(|_| invalid())?;
    if bytes.is_empty() || (bytes.len() as u64) > MAX_MMDB_IMPORT_BYTES {
        return Err(invalid());
    }
    Ok(bytes)
}

fn validate_mmdb_metadata(reader: &Reader<Vec<u8>>) -> AppResult<()> {
    let invalid =
        || AppError::new(ErrorCode::GeoIpLookupFailed).with_param("reason", "invalid_mmdb");

    let md = reader.metadata();
    if md.binary_format_major_version != 2
        || md.database_type.trim().is_empty()
        || is_non_geoip_database_type(&md.database_type)
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_mmdb_city_compatibility(reader: &Reader<Vec<u8>>) -> AppResult<()> {
    let invalid =
        || AppError::new(ErrorCode::GeoIpLookupFailed).with_param("reason", "invalid_mmdb");

    let mut sampled_records: usize = 0;
    let mut has_populated_geoip = false;

    // Probe 8.8.8.8 if present in the database.
    match reader.lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))) {
        Ok(res) => {
            if res.has_data() {
                let city: geoip2::City<'_> =
                    res.decode().map_err(|_| invalid())?.ok_or_else(invalid)?;
                sampled_records += 1;
                if city_has_geoip_field(&city) {
                    has_populated_geoip = true;
                }
            }
        }
        Err(MaxMindDbError::InvalidInput { .. }) => {}
        Err(_) => return Err(invalid()),
    }

    // Sample real non-empty records from the search tree (0.0.0.0/0 or ::/0) so non-City
    // records outside 8.8.8.8 and ASN/empty-City databases are reliably rejected.
    let networks = reader
        .networks(WithinOptions::default().skip_empty_values())
        .map_err(|_| invalid())?;
    let mut trie_samples: usize = 0;
    for item in networks {
        let lookup = item.map_err(|_| invalid())?;
        if !lookup.has_data() {
            continue;
        }
        let city: geoip2::City<'_> = lookup
            .decode()
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        sampled_records += 1;
        trie_samples += 1;
        if city_has_geoip_field(&city) {
            has_populated_geoip = true;
        }
        if trie_samples >= MAX_MMDB_VALIDATION_SAMPLES {
            break;
        }
    }

    if sampled_records == 0 || !has_populated_geoip {
        return Err(invalid());
    }

    Ok(())
}

/// Strictly validates a staged MMDB before atomic installation:
/// bounded read, metadata & non-GeoIP `database_type` check, full structural
/// `Reader::verify()`, and real GeoIP City/Country record compatibility.
fn open_and_validate_mmdb(path: &Path) -> AppResult<Reader<Vec<u8>>> {
    let invalid =
        || AppError::new(ErrorCode::GeoIpLookupFailed).with_param("reason", "invalid_mmdb");

    let bytes = read_bounded_mmdb_bytes(path)?;
    let reader = Reader::from_source(bytes).map_err(|_| invalid())?;
    validate_mmdb_metadata(&reader)?;
    reader.verify().map_err(|_| invalid())?;
    validate_mmdb_city_compatibility(&reader)?;
    Ok(reader)
}

/// Runtime loader for `<DATA_ROOT>/geoip/geoip.mmdb` enforcing bounded size,
/// metadata compatibility, and sampled City-schema checks while keeping startup fast.
fn open_mmdb_for_lookup(path: &Path) -> AppResult<Reader<Vec<u8>>> {
    let invalid =
        || AppError::new(ErrorCode::GeoIpLookupFailed).with_param("reason", "invalid_mmdb");

    let bytes = read_bounded_mmdb_bytes(path)?;
    let reader = Reader::from_source(bytes).map_err(|_| invalid())?;
    validate_mmdb_metadata(&reader)?;
    validate_mmdb_city_compatibility(&reader)?;
    Ok(reader)
}

fn outside_data_root_error() -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "path")
        .with_param("reason", "outside_data_root")
}

fn ensure_safe_geoip_dir(paths: &DataRootPaths) -> AppResult<PathBuf> {
    let geoip_dir = paths.geoip_dir();
    match fs::symlink_metadata(&geoip_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(outside_data_root_error());
            }
            if !meta.is_dir() {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "ensure_geoip_dir")
                    .with_param("path", "geoip"));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&geoip_dir).map_err(|_| {
                AppError::new(ErrorCode::IoError)
                    .with_param("operation", "create_geoip_dir")
                    .with_param("path", "geoip")
            })?;
        }
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "stat_geoip_dir")
                .with_param("path", "geoip"));
        }
    }

    if paths.to_relative_path(&geoip_dir)? != "geoip" {
        return Err(outside_data_root_error());
    }
    Ok(geoip_dir)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use tempfile::TempDir;

    use super::*;
    use crate::test_support::{build_test_mmdb_bytes, MmdbCityEntry};

    fn sample_v4_entry() -> MmdbCityEntry {
        MmdbCityEntry {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            prefix_len: 32,
            country_iso: "US".to_string(),
            country_name: "United States".to_string(),
            city_name: "New York".to_string(),
            time_zone: "America/New_York".to_string(),
            latitude: 40.7128,
            longitude: -74.0060,
        }
    }

    fn sample_v6_entry() -> MmdbCityEntry {
        MmdbCityEntry {
            ip: IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap()),
            prefix_len: 128,
            country_iso: "JP".to_string(),
            country_name: "Japan".to_string(),
            city_name: "Tokyo".to_string(),
            time_zone: "Asia/Tokyo".to_string(),
            latitude: 35.6762,
            longitude: 139.6503,
        }
    }

    #[test]
    fn real_mmdb_v2_import_verify_lookup_and_ipv6_in_ipv4_graceful_none() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let resolver = GeoIpResolver::new(paths.clone());

        // Initially absent -> available = false.
        let s0 = resolver.get_geoip_status().unwrap();
        assert!(!s0.available);
        assert!(s0.rel_path.is_none());

        // Build & verify IPv4-only MMDB v2.
        let v4_bytes = build_test_mmdb_bytes(4, &[sample_v4_entry()]);
        let reader_check = Reader::from_source(v4_bytes.clone()).unwrap();
        reader_check
            .verify()
            .expect("generated v4 MMDB passes maxminddb verify()");

        let src_v4 = tmp.path().join("src_v4.mmdb");
        fs::write(&src_v4, &v4_bytes).unwrap();

        let status = resolver.import_geoip_mmdb(&src_v4).unwrap();
        assert!(status.available);
        assert_eq!(status.rel_path.as_deref(), Some("geoip/geoip.mmdb"));
        assert_eq!(status.database_type.as_deref(), Some("GeoLite2-City"));
        assert_eq!(status.ip_version, Some(4));
        assert_eq!(status.file_size_bytes, Some(v4_bytes.len() as u64));

        // Known IPv4 lookup succeeds.
        let hit = resolver
            .lookup_local(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)))
            .unwrap()
            .expect("known IPv4 hit");
        assert_eq!(hit.country.as_deref(), Some("US"));
        assert_eq!(hit.city.as_deref(), Some("New York"));
        assert_eq!(hit.timezone.as_deref(), Some("America/New_York"));
        assert!((hit.latitude.unwrap() - 40.7128).abs() < 1e-6);

        // Unknown IPv4 returns Ok(None).
        assert!(resolver
            .lookup_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
            .unwrap()
            .is_none());

        // CRITICAL: IPv6 lookup in IPv4-only MMDB returns Ok(None) (not Err!).
        assert!(resolver
            .lookup_local(IpAddr::V6("2001:db8::42".parse().unwrap()))
            .unwrap()
            .is_none());

        // Importing dest onto itself succeeds without truncating.
        let same_status = resolver
            .import_geoip_mmdb(&paths.geoip_mmdb_path())
            .expect("self-import must not truncate");
        assert!(same_status.available);
        assert_eq!(same_status.file_size_bytes, Some(v4_bytes.len() as u64));

        // Build & import dual-stack IPv6 MMDB containing both IPv4 & IPv6 entries.
        let v6_bytes = build_test_mmdb_bytes(6, &[sample_v4_entry(), sample_v6_entry()]);
        let reader_v6 = Reader::from_source(v6_bytes.clone()).unwrap();
        reader_v6
            .verify()
            .expect("generated v6 MMDB passes maxminddb verify()");

        let src_v6 = tmp.path().join("src_v6.mmdb");
        fs::write(&src_v6, &v6_bytes).unwrap();
        let st_v6 = resolver.import_geoip_mmdb(&src_v6).unwrap();
        assert_eq!(st_v6.ip_version, Some(6));

        let hit_v6 = resolver
            .lookup_local(IpAddr::V6("2001:db8::42".parse().unwrap()))
            .unwrap()
            .expect("IPv6 hit");
        assert_eq!(hit_v6.country.as_deref(), Some("JP"));
        assert_eq!(hit_v6.city.as_deref(), Some("Tokyo"));
        assert_eq!(hit_v6.timezone.as_deref(), Some("Asia/Tokyo"));
    }

    #[test]
    fn corrupt_mmdb_rejected_without_clobbering_existing_valid_mmdb() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let resolver = GeoIpResolver::new(paths.clone());

        let valid_bytes = build_test_mmdb_bytes(4, &[sample_v4_entry()]);
        let valid_src = tmp.path().join("valid.mmdb");
        fs::write(&valid_src, &valid_bytes).unwrap();
        resolver.import_geoip_mmdb(&valid_src).unwrap();

        let corrupt_src = tmp.path().join("corrupt.mmdb");
        fs::write(&corrupt_src, b"definitely not a maxmind database").unwrap();
        let err = resolver
            .import_geoip_mmdb(&corrupt_src)
            .expect_err("corrupt mmdb must fail");
        assert_eq!(err.code, ErrorCode::GeoIpLookupFailed);

        // Existing valid database remains completely untouched.
        assert_eq!(fs::read(paths.geoip_mmdb_path()).unwrap(), valid_bytes);
        assert!(resolver.get_geoip_status().unwrap().available);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_rejected_on_import() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let resolver = GeoIpResolver::new(paths.clone());

        let outside_file = tmp.path().join("outside_secret.txt");
        fs::write(&outside_file, b"keep").unwrap();
        symlink(&outside_file, paths.geoip_mmdb_path()).unwrap();

        let valid_src = tmp.path().join("valid.mmdb");
        fs::write(&valid_src, build_test_mmdb_bytes(4, &[sample_v4_entry()])).unwrap();

        let err = resolver
            .import_geoip_mmdb(&valid_src)
            .expect_err("symlinked destination must be rejected");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(fs::read(&outside_file).unwrap(), b"keep");
    }

    #[test]
    fn parses_multiple_geoip_json_schemas_and_merges_with_local_mmdb() {
        // ipwho.is nested timezone.id
        let ipwhois = parse_remote_geoip_body(
            r#"{"ip":"203.0.113.42","success":true,"country_code":"US","city":"New York","latitude":40.7128,"longitude":-74.006,"timezone":{"id":"America/New_York"}}"#,
        )
        .unwrap();
        assert_eq!(ipwhois.exit_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)));
        assert_eq!(ipwhois.country.as_deref(), Some("US"));
        assert_eq!(ipwhois.timezone.as_deref(), Some("America/New_York"));

        // ipinfo.io loc: "lat,lon"
        let ipinfo = parse_remote_geoip_body(
            r#"{"ip":"198.51.100.5","country":"DE","city":"Frankfurt","loc":"50.1109,8.6821","timezone":"Europe/Berlin"}"#,
        )
        .unwrap();
        assert_eq!(ipinfo.country.as_deref(), Some("DE"));
        assert!((ipinfo.latitude.unwrap() - 50.1109).abs() < 1e-6);
        assert!((ipinfo.longitude.unwrap() - 8.6821).abs() < 1e-6);

        // ip-api.com query/countryCode/lat/lon
        let ipapi = parse_remote_geoip_body(
            r#"{"query":"192.0.2.9","countryCode":"GB","city":"London","lat":51.5074,"lon":-0.1278,"timezone":"Europe/London"}"#,
        )
        .unwrap();
        assert_eq!(ipapi.country.as_deref(), Some("GB"));
        assert_eq!(ipapi.city.as_deref(), Some("London"));

        // Failure payloads rejected (including ip-api.com `{"status":"fail",...}`)
        assert!(parse_remote_geoip_body(r#"{"ip":"1.2.3.4","success":false}"#).is_none());
        assert!(parse_remote_geoip_body(r#"{"ip":"1.2.3.4","error":true}"#).is_none());
        assert!(parse_remote_geoip_body(
            r#"{"status":"fail","message":"reserved range","query":"127.0.0.1"}"#
        )
        .is_none());

        // Plain-text IP echo + local MMDB merge -> LocalMmdb source
        let plain = parse_remote_geoip_body("203.0.113.42\n").unwrap();
        let merged = merge_geoip(
            Some(LocalGeoIp {
                country: Some("US".to_string()),
                city: Some("New York".to_string()),
                timezone: Some("America/New_York".to_string()),
                latitude: Some(40.7128),
                longitude: Some(-74.0060),
            }),
            plain,
        );
        assert_eq!(merged.source, GeoIpSource::LocalMmdb);
        assert_eq!(merged.city.as_deref(), Some("New York"));
    }

    #[test]
    fn non_city_mmdb_gracefully_returns_none_on_lookup_and_probe_rejects_incompatible_import() {
        use crate::test_support::build_test_non_city_mmdb_bytes;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let resolver = GeoIpResolver::new(paths.clone());

        // 1. Non-City MMDB matching the 8.8.8.8 validation probe MUST be rejected on import.
        let probe_incompatible =
            build_test_non_city_mmdb_bytes(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 32);
        let probe_src = tmp.path().join("asn_probe.mmdb");
        fs::write(&probe_src, &probe_incompatible).unwrap();
        let import_err = resolver
            .import_geoip_mmdb(&probe_src)
            .expect_err("non-City MMDB hitting probe must be rejected on import");
        assert_eq!(import_err.code, ErrorCode::GeoIpLookupFailed);

        // 2. Pre-existing non-City MMDB on disk for another IP MUST degrade gracefully to Ok(None).
        let other_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
        let non_city_other = build_test_non_city_mmdb_bytes(other_ip, 32);
        fs::write(paths.geoip_mmdb_path(), &non_city_other).unwrap();
        assert_eq!(
            resolver
                .lookup_local(other_ip)
                .expect("decode failure must gracefully degrade to Ok(None)"),
            None
        );
    }

    #[test]
    fn cfm_geoip_endpoints_env_override_and_scheme_filtering() {
        struct EnvGuard(Option<String>);
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(prev) => std::env::set_var(ENV_GEOIP_ENDPOINTS, prev),
                    None => std::env::remove_var(ENV_GEOIP_ENDPOINTS),
                }
            }
        }

        let _guard = EnvGuard(std::env::var(ENV_GEOIP_ENDPOINTS).ok());
        std::env::set_var(
            ENV_GEOIP_ENDPOINTS,
            "file:///etc/passwd, ftp://bad.example/geo, javascript:alert(1), https://geo1.example.test/json, http://127.0.0.1:8080/geo",
        );

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        let resolver = GeoIpResolver::new(paths);
        assert_eq!(
            resolver.effective_endpoints(),
            vec![
                "https://geo1.example.test/json".to_string(),
                "http://127.0.0.1:8080/geo".to_string(),
            ]
        );
    }

    fn encode_mmdb_hdr(buf: &mut Vec<u8>, type_num: u8, size: usize) {
        let size_bits: u8 = if size < 29 {
            size as u8
        } else if size <= 284 {
            29
        } else {
            30
        };
        if type_num <= 7 {
            buf.push((type_num << 5) | size_bits);
        } else {
            buf.push(size_bits);
            buf.push(type_num - 7);
        }
        if (29..=284).contains(&size) {
            buf.push((size - 29) as u8);
        } else if size > 284 {
            buf.extend_from_slice(&((size - 285) as u16).to_be_bytes());
        }
    }

    fn encode_mmdb_string(buf: &mut Vec<u8>, s: &str) {
        encode_mmdb_hdr(buf, 2, s.len());
        buf.extend_from_slice(s.as_bytes());
    }

    fn encode_mmdb_u64(buf: &mut Vec<u8>, type_num: u8, val: u64) {
        let be = val.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        let slice = &be[first..];
        encode_mmdb_hdr(buf, type_num, slice.len());
        buf.extend_from_slice(slice);
    }

    /// Minimal custom IPv4 MMDB v2 builder for testing edge-case `database_type`,
    /// custom record payloads, empty trees, and structurally corrupt data sections.
    fn build_custom_v4_mmdb(database_type: &str, records: &[(Ipv4Addr, u8, Vec<u8>)]) -> Vec<u8> {
        #[derive(Clone, Copy)]
        enum Slot {
            Empty,
            Node(usize),
            Data(usize),
        }

        let mut nodes: Vec<[Slot; 2]> = vec![[Slot::Empty, Slot::Empty]];
        let mut data_section = Vec::new();

        for (ip, prefix_len, payload) in records {
            let offset = data_section.len();
            data_section.extend_from_slice(payload);

            let bits = u32::from(*ip);
            let mut node_idx = 0usize;
            for bit_pos in 0..*prefix_len {
                let shift = 31 - u32::from(bit_pos);
                let bit = ((bits >> shift) & 1) as usize;
                if bit_pos + 1 == *prefix_len {
                    nodes[node_idx][bit] = Slot::Data(offset);
                } else {
                    match nodes[node_idx][bit] {
                        Slot::Node(next) => node_idx = next,
                        Slot::Empty | Slot::Data(_) => {
                            let new_idx = nodes.len();
                            nodes.push([Slot::Empty, Slot::Empty]);
                            nodes[node_idx][bit] = Slot::Node(new_idx);
                            node_idx = new_idx;
                        }
                    }
                }
            }
        }

        let node_count = nodes.len() as u32;
        let mut out = Vec::with_capacity(nodes.len() * 6 + 16 + data_section.len() + 256);
        for pair in &nodes {
            for slot in pair {
                let val: u32 = match *slot {
                    Slot::Empty => node_count,
                    Slot::Node(idx) => idx as u32,
                    Slot::Data(off) => node_count + 16 + off as u32,
                };
                out.extend_from_slice(&val.to_be_bytes()[1..4]);
            }
        }

        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&data_section);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");

        encode_mmdb_hdr(&mut out, 7, 9);
        encode_mmdb_string(&mut out, "binary_format_major_version");
        encode_mmdb_u64(&mut out, 5, 2);
        encode_mmdb_string(&mut out, "binary_format_minor_version");
        encode_mmdb_u64(&mut out, 5, 0);
        encode_mmdb_string(&mut out, "build_epoch");
        encode_mmdb_u64(&mut out, 9, 1_760_000_000);
        encode_mmdb_string(&mut out, "database_type");
        encode_mmdb_string(&mut out, database_type);
        encode_mmdb_string(&mut out, "description");
        encode_mmdb_hdr(&mut out, 7, 1);
        encode_mmdb_string(&mut out, "en");
        encode_mmdb_string(&mut out, "Camoufox Custom Test MMDB");
        encode_mmdb_string(&mut out, "ip_version");
        encode_mmdb_u64(&mut out, 5, 4);
        encode_mmdb_string(&mut out, "languages");
        encode_mmdb_hdr(&mut out, 11, 1);
        encode_mmdb_string(&mut out, "en");
        encode_mmdb_string(&mut out, "node_count");
        encode_mmdb_u64(&mut out, 6, u64::from(node_count));
        encode_mmdb_string(&mut out, "record_size");
        encode_mmdb_u64(&mut out, 5, 24);
        out
    }

    fn encode_asn_payload() -> Vec<u8> {
        let mut p = Vec::new();
        encode_mmdb_hdr(&mut p, 7, 2);
        encode_mmdb_string(&mut p, "autonomous_system_number");
        encode_mmdb_u64(&mut p, 6, 15_169);
        encode_mmdb_string(&mut p, "autonomous_system_organization");
        encode_mmdb_string(&mut p, "GOOGLE");
        p
    }

    fn encode_bad_country_type_payload() -> Vec<u8> {
        let mut p = Vec::new();
        encode_mmdb_hdr(&mut p, 7, 1);
        encode_mmdb_string(&mut p, "country");
        encode_mmdb_u64(&mut p, 6, 999);
        p
    }

    fn encode_country_only_payload(iso: &str) -> Vec<u8> {
        let mut p = Vec::new();
        encode_mmdb_hdr(&mut p, 7, 1);
        encode_mmdb_string(&mut p, "country");
        encode_mmdb_hdr(&mut p, 7, 1);
        encode_mmdb_string(&mut p, "iso_code");
        encode_mmdb_string(&mut p, iso);
        p
    }

    fn encode_corrupt_double_payload() -> Vec<u8> {
        // Type 3 (IEEE-754 double) MUST have size 8; size 3 fails `Reader::verify()`.
        vec![(3 << 5) | 3, 0x01, 0x02, 0x03]
    }

    fn assert_geoip_dir_clean(paths: &DataRootPaths, expected_bytes: &[u8]) {
        assert_eq!(fs::read(paths.geoip_mmdb_path()).unwrap(), expected_bytes);
        let entries: Vec<String> = fs::read_dir(paths.geoip_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            entries,
            vec!["geoip.mmdb".to_string()],
            "rejected import must leave zero .tmp files behind"
        );
    }

    #[test]
    fn import_rejects_authentic_asn_non_8888_bad_type_and_corrupt_data_without_clobber() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let resolver = GeoIpResolver::new(paths.clone());

        // Seed a valid GeoLite2-City database first.
        let valid_bytes = build_test_mmdb_bytes(4, &[sample_v4_entry()]);
        let valid_src = tmp.path().join("valid.mmdb");
        fs::write(&valid_src, &valid_bytes).unwrap();
        let initial = resolver.import_geoip_mmdb(&valid_src).unwrap();
        assert!(initial.available);
        assert_eq!(initial.database_type.as_deref(), Some("GeoLite2-City"));

        // Vector 1: Authentic MaxMind GeoLite2-ASN (real ASN schema, passes Reader::verify(),
        // decodes as empty City::default()).
        let asn_bytes = build_custom_v4_mmdb(
            "GeoLite2-ASN",
            &[(Ipv4Addr::new(8, 8, 8, 8), 32, encode_asn_payload())],
        );
        Reader::from_source(asn_bytes.clone())
            .unwrap()
            .verify()
            .expect("authentic GeoLite2-ASN fixture is structurally valid MMDB");
        let asn_src = tmp.path().join("GeoLite2-ASN.mmdb");
        fs::write(&asn_src, &asn_bytes).unwrap();
        let err1 = resolver
            .import_geoip_mmdb(&asn_src)
            .expect_err("authentic GeoLite2-ASN must be rejected on import");
        assert_eq!(err1.code, ErrorCode::GeoIpLookupFailed);
        assert_geoip_dir_clean(&paths, &valid_bytes);

        // Vector 1b: Authentic ASN records with spoofed `database_type = "GeoLite2-City"`
        // MUST ALSO be rejected because no sampled record populates any GeoIP field!
        let spoofed_asn_bytes = build_custom_v4_mmdb(
            "GeoLite2-City",
            &[(Ipv4Addr::new(198, 51, 100, 10), 32, encode_asn_payload())],
        );
        Reader::from_source(spoofed_asn_bytes.clone())
            .unwrap()
            .verify()
            .expect("spoofed ASN fixture is structurally valid MMDB");
        let spoofed_src = tmp.path().join("spoofed_asn.mmdb");
        fs::write(&spoofed_src, &spoofed_asn_bytes).unwrap();
        let err1b = resolver
            .import_geoip_mmdb(&spoofed_src)
            .expect_err("ASN-only records with spoofed GeoLite2-City type must be rejected");
        assert_eq!(err1b.code, ErrorCode::GeoIpLookupFailed);
        assert_geoip_dir_clean(&paths, &valid_bytes);

        // Vector 2: Bad-type non-8.8.8.8 MMDB (`database_type = "GeoLite2-City"`, non-City
        // record only at 198.51.100.55; 8.8.8.8 has no data).
        let bad_type_bytes = build_custom_v4_mmdb(
            "GeoLite2-City",
            &[(
                Ipv4Addr::new(198, 51, 100, 55),
                32,
                encode_bad_country_type_payload(),
            )],
        );
        Reader::from_source(bad_type_bytes.clone())
            .unwrap()
            .verify()
            .expect("bad-type fixture is structurally valid MMDB");
        let bad_type_src = tmp.path().join("bad_type_non_8888.mmdb");
        fs::write(&bad_type_src, &bad_type_bytes).unwrap();
        let err2 = resolver
            .import_geoip_mmdb(&bad_type_src)
            .expect_err("non-8.8.8.8 bad-type MMDB must be rejected on import");
        assert_eq!(err2.code, ErrorCode::GeoIpLookupFailed);
        assert_geoip_dir_clean(&paths, &valid_bytes);

        // Vector 3: Structurally corrupt data-section MMDB failing `Reader::verify()`
        // (valid metadata, empty 8.8.8.8, and > MAX_MMDB_VALIDATION_SAMPLES valid records
        // ahead of the corrupt record so only full `Reader::verify()` catches it).
        let mut records = Vec::new();
        for host_octet in 1u8..=40u8 {
            records.push((
                Ipv4Addr::new(1, 0, 0, host_octet),
                32,
                encode_country_only_payload("US"),
            ));
        }
        records.push((
            Ipv4Addr::new(198, 51, 100, 77),
            32,
            encode_corrupt_double_payload(),
        ));
        let corrupt_data_bytes = build_custom_v4_mmdb("GeoLite2-City", &records);
        let corrupt_reader = Reader::from_source(corrupt_data_bytes.clone())
            .expect("corrupt data-section fixture opens with valid metadata");
        assert!(
            corrupt_reader.verify().is_err(),
            "corrupt data-section fixture must fail Reader::verify()"
        );
        assert!(
            !corrupt_reader
                .lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
                .unwrap()
                .has_data(),
            "8.8.8.8 must be empty in corrupt data-section fixture"
        );
        let corrupt_src = tmp.path().join("corrupt_data_section.mmdb");
        fs::write(&corrupt_src, &corrupt_data_bytes).unwrap();
        let err3 = resolver
            .import_geoip_mmdb(&corrupt_src)
            .expect_err("corrupt data-section MMDB must be rejected by Reader::verify()");
        assert_eq!(err3.code, ErrorCode::GeoIpLookupFailed);
        assert_geoip_dir_clean(&paths, &valid_bytes);

        // Vector 4: Empty MMDB (zero data records) MUST be rejected.
        let empty_tree_bytes = build_custom_v4_mmdb("GeoLite2-City", &[]);
        let empty_src = tmp.path().join("empty_tree.mmdb");
        fs::write(&empty_src, &empty_tree_bytes).unwrap();
        let err4 = resolver
            .import_geoip_mmdb(&empty_src)
            .expect_err("empty MMDB with zero records must be rejected");
        assert_eq!(err4.code, ErrorCode::GeoIpLookupFailed);
        assert_geoip_dir_clean(&paths, &valid_bytes);

        // Positive check: Valid GeoLite2-Country database (country.iso_code only) MUST PASS!
        let country_bytes = build_custom_v4_mmdb(
            "GeoLite2-Country",
            &[(
                Ipv4Addr::new(198, 51, 100, 99),
                32,
                encode_country_only_payload("DE"),
            )],
        );
        let country_src = tmp.path().join("GeoLite2-Country.mmdb");
        fs::write(&country_src, &country_bytes).unwrap();
        let country_status = resolver
            .import_geoip_mmdb(&country_src)
            .expect("valid GeoLite2-Country database must be accepted");
        assert!(country_status.available);
        assert_eq!(
            country_status.database_type.as_deref(),
            Some("GeoLite2-Country")
        );
        let hit = resolver
            .lookup_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))
            .unwrap()
            .expect("country lookup hit");
        assert_eq!(hit.country.as_deref(), Some("DE"));

        // Non-GeoIP database_type classifier unit assertions (including no false positives).
        for bad in [
            "GeoLite2-ASN",
            "GeoIP2-ASN",
            "GeoIP2-ISP",
            "GeoIP2-Anonymous-IP",
            "GeoIP2-Connection-Type",
            "GeoIP2-Domain",
            "Tor-Exit-Nodes",
            "GeoIP2-Tor",
        ] {
            assert!(
                is_non_geoip_database_type(bad),
                "expected {bad} to be rejected"
            );
        }
        for good in [
            "GeoLite2-City",
            "GeoIP2-City",
            "GeoLite2-Country",
            "GeoIP2-Enterprise",
            "DBIP-City-Lite",
            "Custom-Territory-City",
        ] {
            assert!(
                !is_non_geoip_database_type(good),
                "expected {good} to be allowed"
            );
        }
    }

    #[test]
    fn externally_dropped_oversized_or_asn_mmdb_degrades_gracefully_and_ipv6_only_imports() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let resolver = GeoIpResolver::new(paths.clone());

        // 1. Valid IPv6-only MMDB (no IPv4 records at all) MUST pass import validation.
        let v6_only_bytes = build_test_mmdb_bytes(6, &[sample_v6_entry()]);
        let v6_only_src = tmp.path().join("v6_only.mmdb");
        fs::write(&v6_only_src, &v6_only_bytes).unwrap();
        let st = resolver
            .import_geoip_mmdb(&v6_only_src)
            .expect("valid IPv6-only GeoLite2-City MMDB must pass import");
        assert!(st.available);
        assert_eq!(st.ip_version, Some(6));
        let hit = resolver
            .lookup_local(IpAddr::V6("2001:db8::42".parse().unwrap()))
            .unwrap()
            .expect("IPv6-only lookup hit");
        assert_eq!(hit.country.as_deref(), Some("JP"));

        // 2. Externally dropped authentic GeoLite2-ASN.mmdb MUST NOT error in lookup_local
        //    and MUST report unavailable in get_geoip_status (preserving Layer 2 fallback).
        let asn_bytes = build_custom_v4_mmdb(
            "GeoLite2-ASN",
            &[(Ipv4Addr::new(8, 8, 8, 8), 32, encode_asn_payload())],
        );
        fs::write(paths.geoip_mmdb_path(), &asn_bytes).unwrap();
        assert_eq!(
            resolver
                .lookup_local(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
                .expect("externally dropped ASN MMDB must degrade gracefully"),
            None
        );
        assert!(!resolver.get_geoip_status().unwrap().available);

        // 3. Externally dropped oversized (> MAX_MMDB_IMPORT_BYTES) file MUST be skipped
        //    before allocation (returning Ok(None) / available=false without OOM).
        #[cfg(unix)]
        {
            let f = File::create(paths.geoip_mmdb_path()).unwrap();
            f.set_len(MAX_MMDB_IMPORT_BYTES + 1).unwrap();
            drop(f);

            assert_eq!(
                resolver
                    .lookup_local(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
                    .expect("oversized external MMDB must degrade gracefully without OOM"),
                None
            );
            assert!(!resolver.get_geoip_status().unwrap().available);
        }
    }
}
