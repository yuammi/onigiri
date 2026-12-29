//! Runtime `CAMOU_CONFIG` assembly (`F026`): UA-only Firefox major version sync,
//! proxy-aligned network/geo/locale/WebRTC resolution, explicit uBO + mounted addons,
//! and final `PropertiesSchema` sanitization.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use cfm_domain::kernel_layout::CAMOUFOX_MACOS_APP_BUNDLE_NAMES;
use cfm_domain::models::{
    NetworkPolicy, PinnedHardware, ProfileFingerprint, ProxyHealthReport, ProxyNode,
};
use cfm_domain::AppResult;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use specta::Type;

use crate::schema::{FilteredKeyDiagnostic, PropertiesSchema, SchemaSource};

/// Canonical default locale & timezone profile for an ISO-3166-1 alpha-2 country code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountryLocaleDefault {
    pub country: &'static str,
    pub language: &'static str,
    pub script: Option<&'static str>,
    pub locale_all: &'static str,
    pub accept_language: &'static str,
    pub default_timezone: &'static str,
}

const COUNTRY_LOCALE_TABLE: &[CountryLocaleDefault] = &[
    CountryLocaleDefault {
        country: "US",
        language: "en",
        script: None,
        locale_all: "en-US, en",
        accept_language: "en-US,en;q=0.9",
        default_timezone: "America/New_York",
    },
    CountryLocaleDefault {
        country: "GB",
        language: "en",
        script: None,
        locale_all: "en-GB, en",
        accept_language: "en-GB,en;q=0.9",
        default_timezone: "Europe/London",
    },
    CountryLocaleDefault {
        country: "CA",
        language: "en",
        script: None,
        locale_all: "en-CA, en, fr-CA, fr",
        accept_language: "en-CA,en;q=0.9,fr-CA;q=0.8",
        default_timezone: "America/Toronto",
    },
    CountryLocaleDefault {
        country: "AU",
        language: "en",
        script: None,
        locale_all: "en-AU, en",
        accept_language: "en-AU,en;q=0.9",
        default_timezone: "Australia/Sydney",
    },
    CountryLocaleDefault {
        country: "NZ",
        language: "en",
        script: None,
        locale_all: "en-NZ, en",
        accept_language: "en-NZ,en;q=0.9",
        default_timezone: "Pacific/Auckland",
    },
    CountryLocaleDefault {
        country: "IE",
        language: "en",
        script: None,
        locale_all: "en-IE, en",
        accept_language: "en-IE,en;q=0.9",
        default_timezone: "Europe/Dublin",
    },
    CountryLocaleDefault {
        country: "SG",
        language: "en",
        script: None,
        locale_all: "en-SG, en, zh-SG",
        accept_language: "en-SG,en;q=0.9,zh-SG;q=0.8",
        default_timezone: "Asia/Singapore",
    },
    CountryLocaleDefault {
        country: "DE",
        language: "de",
        script: None,
        locale_all: "de-DE, de, en-US, en",
        accept_language: "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Berlin",
    },
    CountryLocaleDefault {
        country: "AT",
        language: "de",
        script: None,
        locale_all: "de-AT, de, en-US, en",
        accept_language: "de-AT,de;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Vienna",
    },
    CountryLocaleDefault {
        country: "CH",
        language: "de",
        script: None,
        locale_all: "de-CH, de, fr-CH, en",
        accept_language: "de-CH,de;q=0.9,fr-CH;q=0.8,en;q=0.7",
        default_timezone: "Europe/Zurich",
    },
    CountryLocaleDefault {
        country: "FR",
        language: "fr",
        script: None,
        locale_all: "fr-FR, fr, en-US, en",
        accept_language: "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Paris",
    },
    CountryLocaleDefault {
        country: "BE",
        language: "nl",
        script: None,
        locale_all: "nl-BE, nl, fr-BE, en",
        accept_language: "nl-BE,nl;q=0.9,fr-BE;q=0.8,en;q=0.7",
        default_timezone: "Europe/Brussels",
    },
    CountryLocaleDefault {
        country: "NL",
        language: "nl",
        script: None,
        locale_all: "nl-NL, nl, en-US, en",
        accept_language: "nl-NL,nl;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Amsterdam",
    },
    CountryLocaleDefault {
        country: "ES",
        language: "es",
        script: None,
        locale_all: "es-ES, es, en-US, en",
        accept_language: "es-ES,es;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Madrid",
    },
    CountryLocaleDefault {
        country: "IT",
        language: "it",
        script: None,
        locale_all: "it-IT, it, en-US, en",
        accept_language: "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Rome",
    },
    CountryLocaleDefault {
        country: "PT",
        language: "pt",
        script: None,
        locale_all: "pt-PT, pt, en-US, en",
        accept_language: "pt-PT,pt;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Lisbon",
    },
    CountryLocaleDefault {
        country: "BR",
        language: "pt",
        script: None,
        locale_all: "pt-BR, pt, en-US, en",
        accept_language: "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "America/Sao_Paulo",
    },
    CountryLocaleDefault {
        country: "MX",
        language: "es",
        script: None,
        locale_all: "es-MX, es, en-US, en",
        accept_language: "es-MX,es;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "America/Mexico_City",
    },
    CountryLocaleDefault {
        country: "AR",
        language: "es",
        script: None,
        locale_all: "es-AR, es, en-US, en",
        accept_language: "es-AR,es;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "America/Argentina/Buenos_Aires",
    },
    CountryLocaleDefault {
        country: "CL",
        language: "es",
        script: None,
        locale_all: "es-CL, es, en-US, en",
        accept_language: "es-CL,es;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "America/Santiago",
    },
    CountryLocaleDefault {
        country: "CO",
        language: "es",
        script: None,
        locale_all: "es-CO, es, en-US, en",
        accept_language: "es-CO,es;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "America/Bogota",
    },
    CountryLocaleDefault {
        country: "PE",
        language: "es",
        script: None,
        locale_all: "es-PE, es, en-US, en",
        accept_language: "es-PE,es;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "America/Lima",
    },
    CountryLocaleDefault {
        country: "JP",
        language: "ja",
        script: None,
        locale_all: "ja-JP, ja, en-US, en",
        accept_language: "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Tokyo",
    },
    CountryLocaleDefault {
        country: "KR",
        language: "ko",
        script: None,
        locale_all: "ko-KR, ko, en-US, en",
        accept_language: "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Seoul",
    },
    CountryLocaleDefault {
        country: "CN",
        language: "zh",
        script: Some("Hans"),
        locale_all: "zh-CN, zh, en-US, en",
        accept_language: "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Shanghai",
    },
    CountryLocaleDefault {
        country: "TW",
        language: "zh",
        script: Some("Hant"),
        locale_all: "zh-TW, zh, en-US, en",
        accept_language: "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Taipei",
    },
    CountryLocaleDefault {
        country: "HK",
        language: "zh",
        script: Some("Hant"),
        locale_all: "zh-HK, zh, en-GB, en",
        accept_language: "zh-HK,zh;q=0.9,en-GB;q=0.8,en;q=0.7",
        default_timezone: "Asia/Hong_Kong",
    },
    CountryLocaleDefault {
        country: "MO",
        language: "zh",
        script: Some("Hant"),
        locale_all: "zh-MO, zh, en-US, en",
        accept_language: "zh-MO,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Macau",
    },
    CountryLocaleDefault {
        country: "PL",
        language: "pl",
        script: None,
        locale_all: "pl-PL, pl, en-US, en",
        accept_language: "pl-PL,pl;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Warsaw",
    },
    CountryLocaleDefault {
        country: "SE",
        language: "sv",
        script: None,
        locale_all: "sv-SE, sv, en-US, en",
        accept_language: "sv-SE,sv;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Stockholm",
    },
    CountryLocaleDefault {
        country: "NO",
        language: "nb",
        script: None,
        locale_all: "nb-NO, nb, en-US, en",
        accept_language: "nb-NO,nb;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Oslo",
    },
    CountryLocaleDefault {
        country: "DK",
        language: "da",
        script: None,
        locale_all: "da-DK, da, en-US, en",
        accept_language: "da-DK,da;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Copenhagen",
    },
    CountryLocaleDefault {
        country: "FI",
        language: "fi",
        script: None,
        locale_all: "fi-FI, fi, en-US, en",
        accept_language: "fi-FI,fi;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Helsinki",
    },
    CountryLocaleDefault {
        country: "CZ",
        language: "cs",
        script: None,
        locale_all: "cs-CZ, cs, en-US, en",
        accept_language: "cs-CZ,cs;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Prague",
    },
    CountryLocaleDefault {
        country: "SK",
        language: "sk",
        script: None,
        locale_all: "sk-SK, sk, en-US, en",
        accept_language: "sk-SK,sk;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Bratislava",
    },
    CountryLocaleDefault {
        country: "HU",
        language: "hu",
        script: None,
        locale_all: "hu-HU, hu, en-US, en",
        accept_language: "hu-HU,hu;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Budapest",
    },
    CountryLocaleDefault {
        country: "RO",
        language: "ro",
        script: None,
        locale_all: "ro-RO, ro, en-US, en",
        accept_language: "ro-RO,ro;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Bucharest",
    },
    CountryLocaleDefault {
        country: "BG",
        language: "bg",
        script: None,
        locale_all: "bg-BG, bg, en-US, en",
        accept_language: "bg-BG,bg;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Sofia",
    },
    CountryLocaleDefault {
        country: "GR",
        language: "el",
        script: None,
        locale_all: "el-GR, el, en-US, en",
        accept_language: "el-GR,el;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Athens",
    },
    CountryLocaleDefault {
        country: "TR",
        language: "tr",
        script: None,
        locale_all: "tr-TR, tr, en-US, en",
        accept_language: "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Istanbul",
    },
    CountryLocaleDefault {
        country: "RU",
        language: "ru",
        script: None,
        locale_all: "ru-RU, ru, en-US, en",
        accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Moscow",
    },
    CountryLocaleDefault {
        country: "UA",
        language: "uk",
        script: None,
        locale_all: "uk-UA, uk, en-US, en",
        accept_language: "uk-UA,uk;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Kyiv",
    },
    CountryLocaleDefault {
        country: "IL",
        language: "he",
        script: None,
        locale_all: "he-IL, he, en-US, en",
        accept_language: "he-IL,he;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Jerusalem",
    },
    CountryLocaleDefault {
        country: "AE",
        language: "ar",
        script: None,
        locale_all: "ar-AE, ar, en-US, en",
        accept_language: "ar-AE,ar;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Dubai",
    },
    CountryLocaleDefault {
        country: "SA",
        language: "ar",
        script: None,
        locale_all: "ar-SA, ar, en-US, en",
        accept_language: "ar-SA,ar;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Riyadh",
    },
    CountryLocaleDefault {
        country: "IN",
        language: "en",
        script: None,
        locale_all: "en-IN, en, hi-IN",
        accept_language: "en-IN,en;q=0.9,hi-IN;q=0.8",
        default_timezone: "Asia/Kolkata",
    },
    CountryLocaleDefault {
        country: "ID",
        language: "id",
        script: None,
        locale_all: "id-ID, id, en-US, en",
        accept_language: "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Jakarta",
    },
    CountryLocaleDefault {
        country: "TH",
        language: "th",
        script: None,
        locale_all: "th-TH, th, en-US, en",
        accept_language: "th-TH,th;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Bangkok",
    },
    CountryLocaleDefault {
        country: "VN",
        language: "vi",
        script: None,
        locale_all: "vi-VN, vi, en-US, en",
        accept_language: "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Ho_Chi_Minh",
    },
    CountryLocaleDefault {
        country: "MY",
        language: "ms",
        script: None,
        locale_all: "ms-MY, ms, en-US, en",
        accept_language: "ms-MY,ms;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Kuala_Lumpur",
    },
    CountryLocaleDefault {
        country: "PH",
        language: "en",
        script: None,
        locale_all: "en-PH, en",
        accept_language: "en-PH,en;q=0.9",
        default_timezone: "Asia/Manila",
    },
    CountryLocaleDefault {
        country: "ZA",
        language: "en",
        script: None,
        locale_all: "en-ZA, en",
        accept_language: "en-ZA,en;q=0.9",
        default_timezone: "Africa/Johannesburg",
    },
    CountryLocaleDefault {
        country: "NG",
        language: "en",
        script: None,
        locale_all: "en-NG, en",
        accept_language: "en-NG,en;q=0.9",
        default_timezone: "Africa/Lagos",
    },
    CountryLocaleDefault {
        country: "EG",
        language: "ar",
        script: None,
        locale_all: "ar-EG, ar, en-US, en",
        accept_language: "ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Africa/Cairo",
    },
    CountryLocaleDefault {
        country: "KE",
        language: "en",
        script: None,
        locale_all: "en-KE, en",
        accept_language: "en-KE,en;q=0.9",
        default_timezone: "Africa/Nairobi",
    },
    CountryLocaleDefault {
        country: "LU",
        language: "fr",
        script: None,
        locale_all: "fr-LU, fr, de-LU, en",
        accept_language: "fr-LU,fr;q=0.9,de-LU;q=0.8,en;q=0.7",
        default_timezone: "Europe/Luxembourg",
    },
    CountryLocaleDefault {
        country: "LT",
        language: "lt",
        script: None,
        locale_all: "lt-LT, lt, en-US, en",
        accept_language: "lt-LT,lt;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Vilnius",
    },
    CountryLocaleDefault {
        country: "LV",
        language: "lv",
        script: None,
        locale_all: "lv-LV, lv, en-US, en",
        accept_language: "lv-LV,lv;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Riga",
    },
    CountryLocaleDefault {
        country: "EE",
        language: "et",
        script: None,
        locale_all: "et-EE, et, en-US, en",
        accept_language: "et-EE,et;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Tallinn",
    },
    CountryLocaleDefault {
        country: "IS",
        language: "is",
        script: None,
        locale_all: "is-IS, is, en-US, en",
        accept_language: "is-IS,is;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Atlantic/Reykjavik",
    },
    CountryLocaleDefault {
        country: "HR",
        language: "hr",
        script: None,
        locale_all: "hr-HR, hr, en-US, en",
        accept_language: "hr-HR,hr;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Zagreb",
    },
    CountryLocaleDefault {
        country: "RS",
        language: "sr",
        script: None,
        locale_all: "sr-RS, sr, en-US, en",
        accept_language: "sr-RS,sr;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Belgrade",
    },
    CountryLocaleDefault {
        country: "SI",
        language: "sl",
        script: None,
        locale_all: "sl-SI, sl, en-US, en",
        accept_language: "sl-SI,sl;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Europe/Ljubljana",
    },
    CountryLocaleDefault {
        country: "PK",
        language: "ur",
        script: None,
        locale_all: "ur-PK, ur, en-US, en",
        accept_language: "ur-PK,ur;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Karachi",
    },
    CountryLocaleDefault {
        country: "BD",
        language: "bn",
        script: None,
        locale_all: "bn-BD, bn, en-US, en",
        accept_language: "bn-BD,bn;q=0.9,en-US;q=0.8,en;q=0.7",
        default_timezone: "Asia/Dhaka",
    },
    CountryLocaleDefault {
        country: "KZ",
        language: "kk",
        script: None,
        locale_all: "kk-KZ, kk, ru-KZ, en",
        accept_language: "kk-KZ,kk;q=0.9,ru-KZ;q=0.8,en;q=0.7",
        default_timezone: "Asia/Almaty",
    },
];

/// Normalizes an ISO-3166-1 alpha-2 country/region code (trim, uppercase, `"UK"` -> `"GB"`).
pub(crate) fn normalize_iso2(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 2 || !trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "UK" {
        Some("GB".to_string())
    } else {
        Some(upper)
    }
}

/// Looks up the default locale, `Accept-Language`, and canonical IANA timezone for an ISO-2 country.
pub fn country_default_locale(country_iso2: &str) -> Option<&'static CountryLocaleDefault> {
    let normalized = normalize_iso2(country_iso2)?;
    COUNTRY_LOCALE_TABLE
        .iter()
        .find(|entry| entry.country == normalized)
}

/// Normalized proxy exit GeoIP coordinates consumed by both `assembler` and `coherence`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Type)]
pub struct ProxyGeoInput {
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

impl From<&ProxyHealthReport> for ProxyGeoInput {
    fn from(report: &ProxyHealthReport) -> Self {
        Self {
            exit_ip: report.exit_ip.clone(),
            country: report.country.clone(),
            city: report.city.clone(),
            timezone: report.timezone.clone(),
            latitude: report.latitude,
            longitude: report.longitude,
        }
    }
}

impl From<&ProxyNode> for ProxyGeoInput {
    fn from(node: &ProxyNode) -> Self {
        Self {
            exit_ip: node.last_exit_ip.clone(),
            country: node.last_country.clone(),
            city: node.last_city.clone(),
            timezone: node.last_timezone.clone(),
            latitude: node.last_latitude,
            longitude: node.last_longitude,
        }
    }
}

/// Concrete resolved dynamic network alignment produced by [`ProxyAlignedNetwork::resolve`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Type)]
pub struct ResolvedNetworkAlignment {
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy: Option<f64>,
    pub locale_language: Option<String>,
    pub locale_region: Option<String>,
    pub locale_script: Option<String>,
    pub locale_all: Option<String>,
    pub navigator_language: Option<String>,
    pub accept_language: Option<String>,
    pub webrtc_ipv4: Option<String>,
    pub webrtc_ipv6: Option<String>,
    pub network_ipv4_only: bool,
}

/// Complete inputs for assembling a launch-ready `CAMOU_CONFIG` JSON object.
#[derive(Debug, Clone)]
pub struct AssembleRequest<'a> {
    pub fingerprint: &'a ProfileFingerprint,
    pub kernel_firefox_major: Option<u32>,
    pub kernel_resources_dir: Option<&'a Path>,
    pub ubo_addon_dir: Option<&'a Path>,
    pub ubo_enabled: bool,
    pub mounted_extension_dirs: &'a [PathBuf],
    pub proxy_geo: Option<&'a ProxyGeoInput>,
}

/// Assembled & schema-validated `CAMOU_CONFIG` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct AssembledFingerprint {
    pub camou_config: Value,
    pub filtered_keys: Vec<FilteredKeyDiagnostic>,
    pub schema_source: SchemaSource,
    pub resolved_network: ResolvedNetworkAlignment,
    pub ua_synced_to_firefox_major: Option<u32>,
}

/// Replaces ONLY `rv:<digits[.digits]*>` and `Firefox/<digits[.digits]*>` with
/// `rv:<firefox_major>.0` and `Firefox/<firefox_major>.0`.
///
/// Leaves OS tokens, CPU tokens, `Gecko/20100101`, and all other text byte-for-byte intact.
/// If `firefox_major == 0`, returns `ua` unchanged.
pub fn sync_ua_firefox_version(ua: &str, firefox_major: u32) -> String {
    if firefox_major == 0 || ua.is_empty() {
        return ua.to_string();
    }

    let bytes = ua.as_bytes();
    let mut out = String::with_capacity(ua.len() + 8);
    let mut i = 0;

    while i < bytes.len() {
        let prev = if i == 0 { None } else { Some(bytes[i - 1]) };

        // Match `rv:<digits>` when preceded by start, '(', ';', or ASCII whitespace
        if bytes[i..].starts_with(b"rv:")
            && prev.is_none_or(|b| b == b'(' || b == b';' || b.is_ascii_whitespace())
        {
            let ver_start = i + 3;
            if let Some(ver_end) = scan_version_token(bytes, ver_start) {
                out.push_str("rv:");
                out.push_str(&firefox_major.to_string());
                out.push_str(".0");
                i = ver_end;
                continue;
            }
        }

        // Match `Firefox/<digits>` when preceded by start or ASCII whitespace
        if bytes[i..].starts_with(b"Firefox/") && prev.is_none_or(|b| b.is_ascii_whitespace()) {
            let ver_start = i + 8;
            if let Some(ver_end) = scan_version_token(bytes, ver_start) {
                out.push_str("Firefox/");
                out.push_str(&firefox_major.to_string());
                out.push_str(".0");
                i = ver_end;
                continue;
            }
        }

        // Copy next full UTF-8 scalar safely
        if let Some(ch) = ua[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn scan_version_token(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len() || !bytes[start].is_ascii_digit() {
        return None;
    }
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
        end += 1;
    }
    // Strip trailing dot(s) if punctuation immediately follows the version
    while end > start && bytes[end - 1] == b'.' {
        end -= 1;
    }
    if end > start {
        Some(end)
    } else {
        None
    }
}

/// Applies [`sync_ua_firefox_version`] in place to `navigator.userAgent` and `headers.User-Agent`
/// inside [`PinnedHardware::properties`] without mutating any hardware property.
///
/// Returns `true` if either UA string changed.
pub fn sync_pinned_hardware_ua(hardware: &mut PinnedHardware, firefox_major: u32) -> bool {
    if firefox_major == 0 {
        return false;
    }
    let mut changed = false;
    for key in ["navigator.userAgent", "headers.User-Agent"] {
        if let Some(Value::String(existing)) = hardware.properties.get_mut(key) {
            let synced = sync_ua_firefox_version(existing, firefox_major);
            if synced != *existing {
                *existing = synced;
                changed = true;
            }
        }
    }
    changed
}

pub(crate) struct ParsedLangOverride {
    pub(crate) language: String,
    pub(crate) script: Option<String>,
    pub(crate) region: Option<String>,
}

pub(crate) fn parse_language_override(raw: &str) -> Option<ParsedLangOverride> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace('_', "-");
    let mut parts = normalized.split('-').filter(|s| !s.is_empty());
    let first = parts.next()?;
    if !(2..=3).contains(&first.len()) || !first.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let language = first.to_ascii_lowercase();
    let mut script = None;
    let mut region = None;

    for part in parts {
        if script.is_none() && part.len() == 4 && part.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = part.chars();
            if let Some(first_ch) = chars.next() {
                let mut s = String::with_capacity(4);
                s.push(first_ch.to_ascii_uppercase());
                for c in chars {
                    s.push(c.to_ascii_lowercase());
                }
                script = Some(s);
            }
        } else if region.is_none() {
            if let Some(iso2) = normalize_iso2(part) {
                region = Some(iso2);
            }
        }
    }

    Some(ParsedLangOverride {
        language,
        script,
        region,
    })
}

fn valid_coords(lat: f64, lon: f64) -> bool {
    lat.is_finite()
        && lon.is_finite()
        && (-90.0..=90.0).contains(&lat)
        && (-180.0..=180.0).contains(&lon)
}

fn non_empty_trimmed(opt: Option<&String>) -> Option<String> {
    opt.map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// Resolves dynamic proxy-aligned network/geo/locale/WebRTC properties.
pub struct ProxyAlignedNetwork;

impl ProxyAlignedNetwork {
    /// Resolves network, timezone, geolocation, locale, and WebRTC alignment from
    /// [`NetworkPolicy`] (manual overrides take precedence) and optional [`ProxyGeoInput`].
    pub fn resolve(
        policy: &NetworkPolicy,
        proxy_geo: Option<&ProxyGeoInput>,
    ) -> ResolvedNetworkAlignment {
        // 1. Geolocation
        let (latitude, longitude, accuracy) = if let Some(ref geo) = policy.geolocation_override {
            if valid_coords(geo.latitude, geo.longitude) {
                let acc = geo
                    .accuracy
                    .filter(|a| a.is_finite() && *a > 0.0)
                    .unwrap_or(50.0);
                (Some(geo.latitude), Some(geo.longitude), Some(acc))
            } else {
                (None, None, None)
            }
        } else if policy.auto_proxy_align {
            match proxy_geo.and_then(|g| g.latitude.zip(g.longitude)) {
                Some((lat, lon)) if valid_coords(lat, lon) => (Some(lat), Some(lon), Some(50.0)),
                _ => (None, None, None),
            }
        } else {
            (None, None, None)
        };

        // 2. Locale language / region / script
        let parsed_lang_override = policy
            .locale_language_override
            .as_deref()
            .and_then(parse_language_override);

        let proxy_country = proxy_geo
            .and_then(|g| g.country.as_deref())
            .and_then(normalize_iso2);

        let region = policy
            .locale_region_override
            .as_deref()
            .and_then(normalize_iso2)
            .or_else(|| parsed_lang_override.as_ref().and_then(|p| p.region.clone()))
            .or_else(|| {
                if policy.auto_proxy_align {
                    proxy_country.clone()
                } else {
                    None
                }
            });

        let country_default = region.as_deref().and_then(country_default_locale);

        let lang_from_override = parsed_lang_override.is_some();
        let language = parsed_lang_override
            .as_ref()
            .map(|p| p.language.clone())
            .or_else(|| country_default.map(|d| d.language.to_string()))
            .or_else(|| region.as_ref().map(|_| "en".to_string()));

        let script = parsed_lang_override
            .as_ref()
            .and_then(|p| p.script.clone())
            .or_else(|| match (language.as_deref(), region.as_deref()) {
                (Some("zh"), Some("CN" | "SG")) => Some("Hans".to_string()),
                (Some("zh"), Some("TW" | "HK" | "MO")) => Some("Hant".to_string()),
                _ => None,
            });

        let (navigator_language, locale_all, accept_language) =
            match (language.as_deref(), region.as_deref()) {
                (Some(lang), Some(reg)) => {
                    let bcp47 = format!("{lang}-{reg}");
                    // Use curated country-specific multi-language headers when language was auto-derived
                    if !lang_from_override {
                        if let Some(cd) = country_default {
                            (
                                Some(bcp47),
                                Some(cd.locale_all.to_string()),
                                Some(cd.accept_language.to_string()),
                            )
                        } else {
                            let (all, accept) = synthesize_locale_headers(lang, &bcp47);
                            (Some(bcp47), Some(all), Some(accept))
                        }
                    } else {
                        let (all, accept) = synthesize_locale_headers(lang, &bcp47);
                        (Some(bcp47), Some(all), Some(accept))
                    }
                }
                (Some(lang), None) => {
                    let (all, accept) = if lang == "en" {
                        ("en-US, en".to_string(), "en-US,en;q=0.9".to_string())
                    } else {
                        (
                            format!("{lang}, en-US, en"),
                            format!("{lang},en-US;q=0.8,en;q=0.7"),
                        )
                    };
                    (Some(lang.to_string()), Some(all), Some(accept))
                }
                _ => (None, None, None),
            };

        // 3. Timezone — MANDATORY ANTI-LEAK INVARIANT (Edge Case E10):
        // Whenever geolocation OR proxy geo (when auto_proxy_align is enabled) is present,
        // `timezone` MUST ALWAYS be explicitly set. When `auto_proxy_align == false`,
        // `proxy_geo` MUST NEVER leak a country-default timezone.
        let mut timezone = non_empty_trimmed(policy.timezone_override.as_ref()).or_else(|| {
            if policy.auto_proxy_align {
                proxy_geo.and_then(|g| non_empty_trimmed(g.timezone.as_ref()))
            } else {
                None
            }
        });

        let geo_present = latitude.is_some() && longitude.is_some();
        if timezone.is_none() && (geo_present || (policy.auto_proxy_align && proxy_geo.is_some())) {
            let fallback_country = region.as_deref().or(if policy.auto_proxy_align {
                proxy_country.as_deref()
            } else {
                None
            });
            let fallback_tz = fallback_country
                .and_then(country_default_locale)
                .map(|d| d.default_timezone)
                .unwrap_or("Etc/UTC");
            timezone = Some(fallback_tz.to_string());
        }

        // 4. WebRTC & IPv4-Only
        let mut webrtc_ipv4 = None;
        let mut webrtc_ipv6 = None;
        if policy.auto_proxy_align {
            if let Some(ip_str) = proxy_geo.and_then(|g| non_empty_trimmed(g.exit_ip.as_ref())) {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(v4) => webrtc_ipv4 = Some(v4.to_string()),
                        IpAddr::V6(v6) => {
                            if !policy.webrtc_ipv4_only {
                                webrtc_ipv6 = Some(v6.to_string());
                            }
                        }
                    }
                }
            }
        }

        ResolvedNetworkAlignment {
            timezone,
            latitude,
            longitude,
            accuracy,
            locale_language: language,
            locale_region: region,
            locale_script: script,
            locale_all,
            navigator_language,
            accept_language,
            webrtc_ipv4,
            webrtc_ipv6,
            network_ipv4_only: policy.webrtc_ipv4_only,
        }
    }

    /// Emits all populated live `properties.json` keys into `target`.
    pub fn apply_to_map(resolved: &ResolvedNetworkAlignment, target: &mut Map<String, Value>) {
        if let Some(ref tz) = resolved.timezone {
            target.insert("timezone".into(), json!(tz));
        }
        if let (Some(lat), Some(lon)) = (resolved.latitude, resolved.longitude) {
            target.insert("geolocation:latitude".into(), json!(lat));
            target.insert("geolocation:longitude".into(), json!(lon));
            if let Some(acc) = resolved.accuracy {
                target.insert("geolocation:accuracy".into(), json!(acc));
            }
        }
        if let Some(ref lang) = resolved.locale_language {
            target.insert("locale:language".into(), json!(lang));
        }
        if let Some(ref reg) = resolved.locale_region {
            target.insert("locale:region".into(), json!(reg));
        }
        if let Some(ref script) = resolved.locale_script {
            target.insert("locale:script".into(), json!(script));
        }
        if let Some(ref all) = resolved.locale_all {
            target.insert("locale:all".into(), json!(all));
        }
        if let Some(ref nav_lang) = resolved.navigator_language {
            target.insert("navigator.language".into(), json!(nav_lang));
        }
        if let Some(ref accept) = resolved.accept_language {
            target.insert("headers.Accept-Language".into(), json!(accept));
        }
        if let Some(ref ipv4) = resolved.webrtc_ipv4 {
            target.insert("webrtc:ipv4".into(), json!(ipv4));
        }
        if let Some(ref ipv6) = resolved.webrtc_ipv6 {
            target.insert("webrtc:ipv6".into(), json!(ipv6));
        }
        target.insert("network:ipv4Only".into(), json!(resolved.network_ipv4_only));
    }
}

fn synthesize_locale_headers(lang: &str, bcp47: &str) -> (String, String) {
    if lang == "en" {
        (format!("{bcp47}, en"), format!("{bcp47},en;q=0.9"))
    } else {
        (
            format!("{bcp47}, {lang}, en-US, en"),
            format!("{bcp47},{lang};q=0.9,en-US;q=0.8,en;q=0.7"),
        )
    }
}

/// Resolves macOS `Camoucat.app` / `Camoufox.app` `Contents/Resources` transparently when given a bundle root,
/// verifying every intermediate component is a non-symlink directory contained inside `path`.
pub(crate) fn resolve_kernel_resources_dir(path: &Path) -> PathBuf {
    let Ok(canon_root) = std::fs::canonicalize(path) else {
        return path.to_path_buf();
    };
    // Renamed `Camoucat.app` first, legacy `Camoufox.app` as fallback.
    'bundles: for bundle in CAMOUFOX_MACOS_APP_BUNDLE_NAMES {
        let mut cur = path.to_path_buf();
        for comp in [bundle, "Contents", "Resources"] {
            cur.push(comp);
            let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                continue 'bundles;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue 'bundles;
            }
        }
        if let Ok(canon) = std::fs::canonicalize(&cur) {
            if canon.starts_with(&canon_root) {
                return cur;
            }
        }
    }
    path.to_path_buf()
}

/// Hardware preset window geometry keys stripped from default `CAMOU_CONFIG` emission.
///
/// In Camoufox `v159+` (`CamoufoxWindow.sys.mjs`), these keys are NOT spoofed by `xul.dll`;
/// instead, setting any of them triggers a 5-second startup loop (`MozAfterPaint` `moveTo`
/// and `100 ms` `resizeBy` / `restore`) that fights user dragging, resizing, and OS snapping.
/// Keeping these keys in `PinnedHardware.properties` preserves preset records and the
/// `HardwarePreset` window-sizing mode, while omitting them from default `CAMOU_CONFIG` lets
/// users move/resize immediately on open with native coherent `window.*` readings.
/// Explicit user entries in `custom_overrides` are still overlaid verbatim afterwards.
pub const HARDWARE_WINDOW_GEOMETRY_KEYS: [&str; 6] = [
    "window.outerWidth",
    "window.outerHeight",
    "window.innerWidth",
    "window.innerHeight",
    "window.screenX",
    "window.screenY",
];

/// Window dimension keys inside `CAMOU_CONFIG` that override initial window sizing when
/// explicitly supplied via `custom_overrides`.
pub const WINDOW_SIZE_OVERRIDE_KEYS: [&str; 4] = [
    "window.outerWidth",
    "window.outerHeight",
    "window.innerWidth",
    "window.innerHeight",
];

/// Assembles a launch-ready, schema-validated `CAMOU_CONFIG` JSON object.
pub struct FingerprintAssembler;

impl FingerprintAssembler {
    /// Loads [`PropertiesSchema`] from `req.kernel_resources_dir` (with embedded v159 fallback)
    /// and delegates to [`Self::assemble_with_schema`].
    pub fn assemble(req: &AssembleRequest<'_>) -> AppResult<AssembledFingerprint> {
        let schema = PropertiesSchema::load_or_embedded(req.kernel_resources_dir);
        Self::assemble_with_schema(req, &schema)
    }

    /// Deterministic 5-step assembly against an explicitly supplied [`PropertiesSchema`].
    pub fn assemble_with_schema(
        req: &AssembleRequest<'_>,
        schema: &PropertiesSchema,
    ) -> AppResult<AssembledFingerprint> {
        // Step 1: Validate & filter user `custom_overrides` FIRST (fail-fast on type mismatch)
        let (mut validated_overrides, override_diags) =
            schema.validate_and_filter_overrides(&req.fingerprint.custom_overrides)?;

        // Step 2: Start from cloned pinned hardware + UA-only Firefox major version sync
        let mut hardware = req.fingerprint.hardware.clone();
        let ua_synced_to_firefox_major = match req.kernel_firefox_major {
            Some(major) if major > 0 => {
                sync_pinned_hardware_ua(&mut hardware, major);
                Some(major)
            }
            _ => None,
        };
        let mut raw_map = hardware.properties;
        // Strip preset window position/dimension keys so CamoufoxWindow.sys.mjs does not lock
        // the OS window for 5 seconds on startup. `screen.*`, `window.devicePixelRatio`, and
        // all other core anti-detect fingerprints remain intact, and any explicit `window.*`
        // entries inside `validated_overrides` are still overlaid in Step 4 below.
        for key in HARDWARE_WINDOW_GEOMETRY_KEYS {
            raw_map.remove(key);
        }

        // Step 3: Overlay dynamic ProxyAlignedNetwork
        let mut resolved_network =
            ProxyAlignedNetwork::resolve(&req.fingerprint.network_policy, req.proxy_geo);
        ProxyAlignedNetwork::apply_to_map(&resolved_network, &mut raw_map);

        // Step 4: Overlay validated custom_overrides + merged deduplicated addons (mounted + optional uBO)
        let override_addons = validated_overrides.remove("addons");
        for (k, v) in validated_overrides {
            raw_map.insert(k, v);
        }

        // Edge Case E10 strict post-condition: whenever geolocation:latitude or
        // geolocation:longitude is present in raw_map (including via custom_overrides),
        // `timezone` MUST be a non-empty trimmed string so Camoufox never leaks host OS TZ.
        let has_geo_in_map = raw_map.contains_key("geolocation:latitude")
            || raw_map.contains_key("geolocation:longitude");
        if has_geo_in_map {
            let valid_tz = raw_map
                .get("timezone")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            let effective_tz = valid_tz.unwrap_or_else(|| {
                resolved_network
                    .timezone
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Etc/UTC")
                    .to_string()
            });
            raw_map.insert("timezone".into(), Value::String(effective_tz.clone()));
            resolved_network.timezone = Some(effective_tz);
        } else if let Some(tz_override) = raw_map
            .get("timezone")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            resolved_network.timezone = Some(tz_override.to_string());
        }

        let addons = collect_dedup_addons(
            req.mounted_extension_dirs,
            req.ubo_enabled,
            req.ubo_addon_dir,
            req.kernel_resources_dir,
            override_addons.as_ref(),
        );
        if !addons.is_empty() {
            raw_map.insert(
                "addons".into(),
                Value::Array(addons.into_iter().map(Value::String).collect()),
            );
        } else {
            raw_map.remove("addons");
        }

        // Step 5: Final schema filter pass guaranteeing 100% live typed output
        let (sanitized, final_diags) = schema.filter_config(raw_map);
        let filtered_keys = merge_diagnostics(override_diags, final_diags);

        Ok(AssembledFingerprint {
            camou_config: Value::Object(sanitized),
            filtered_keys,
            schema_source: schema.source(),
            resolved_network,
            ua_synced_to_firefox_major,
        })
    }
}

fn normalize_addon_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut end = bytes.len();
    while end > 1 && matches!(bytes[end - 1], b'/' | b'\\') {
        if end == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            break;
        }
        end -= 1;
    }
    Some(trimmed[..end].to_string())
}

fn is_symlink_path(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn collect_dedup_addons(
    mounted_extension_dirs: &[PathBuf],
    ubo_enabled: bool,
    ubo_addon_dir: Option<&Path>,
    kernel_resources_dir: Option<&Path>,
    override_addons: Option<&Value>,
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    let mut push_unique = |candidate: String| {
        if let Some(normalized) = normalize_addon_path(&candidate) {
            if seen.insert(normalized.clone()) {
                out.push(normalized);
            }
        }
    };

    for dir in mounted_extension_dirs {
        push_unique(dir.to_string_lossy().into_owned());
    }

    if ubo_enabled {
        let resolved_ubo = ubo_addon_dir.map(Path::to_path_buf).or_else(|| {
            kernel_resources_dir.and_then(|r| {
                let res = resolve_kernel_resources_dir(r);
                let addons_dir = res.join("addons");
                let ubo_path = addons_dir.join("UBO");
                if is_symlink_path(&addons_dir) || is_symlink_path(&ubo_path) {
                    None
                } else {
                    Some(ubo_path)
                }
            })
        });
        if let Some(ubo_path) = resolved_ubo {
            push_unique(ubo_path.to_string_lossy().into_owned());
        }
    }

    if let Some(Value::Array(items)) = override_addons {
        for item in items {
            if let Some(s) = item.as_str() {
                push_unique(s.to_string());
            }
        }
    }

    out
}

fn merge_diagnostics(
    first: Vec<FilteredKeyDiagnostic>,
    second: Vec<FilteredKeyDiagnostic>,
) -> Vec<FilteredKeyDiagnostic> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for diag in first.into_iter().chain(second) {
        if seen.insert(diag.key.clone()) {
            out.push(diag);
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

#[cfg(test)]
mod tests {
    use std::fs;

    use cfm_domain::models::{GeoCoords, TargetOs};
    use cfm_domain::ErrorCode;
    use uuid::Uuid;

    use super::*;
    use crate::presets::PresetCatalog;
    use crate::schema::FilteredKeyReason;

    fn sample_fingerprint(preset_id: &str) -> ProfileFingerprint {
        let hw = PresetCatalog::global()
            .get_preset(preset_id)
            .expect("preset exists");
        ProfileFingerprint {
            profile_id: Uuid::new_v4(),
            engine_type: "camoufox".to_string(),
            preset_id: hw.preset_id.clone(),
            target_os: hw.target_os,
            hardware: hw,
            network_policy: NetworkPolicy::default(),
            custom_overrides: Value::Object(Map::new()),
            pinned_at: 1_700_000_000,
            revision: 1,
            updated_at: 1_700_000_000,
        }
    }

    #[test]
    fn sync_ua_firefox_version_updates_only_rv_and_firefox_tokens() {
        let win =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0";
        assert_eq!(
            sync_ua_firefox_version(win, 159),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0"
        );

        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:135.0.1) Gecko/20100101 Firefox/135.0.1";
        assert_eq!(
            sync_ua_firefox_version(mac, 160),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:160.0) Gecko/20100101 Firefox/160.0"
        );

        let lin = "Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0";
        assert_eq!(sync_ua_firefox_version(lin, 159), lin);
        assert_eq!(sync_ua_firefox_version(lin, 0), lin);

        // Non-boundary substrings like myserv:12.0 or FakeFirefox/10.0 must NOT be altered
        let tricky = "myserv:12.0 FakeFirefox/10.0 (X11; rv:140.0) Gecko/20100101 Firefox/140.0";
        assert_eq!(
            sync_ua_firefox_version(tricky, 159),
            "myserv:12.0 FakeFirefox/10.0 (X11; rv:159.0) Gecko/20100101 Firefox/159.0"
        );

        // Hardware properties stay untouched when syncing PinnedHardware UA
        let mut hw = PresetCatalog::global()
            .get_preset("win11-rtx3060-16g")
            .expect("preset");
        let gpu_before = hw.properties["webGl:renderer"].clone();
        assert!(sync_pinned_hardware_ua(&mut hw, 162));
        assert_eq!(hw.properties["webGl:renderer"], gpu_before);
        assert!(hw.properties["navigator.userAgent"]
            .as_str()
            .expect("ua")
            .contains("rv:162.0) Gecko/20100101 Firefox/162.0"));
        assert_eq!(
            hw.properties["navigator.userAgent"],
            hw.properties["headers.User-Agent"]
        );
        // Second sync to same major is idempotent
        assert!(!sync_pinned_hardware_ua(&mut hw, 162));
    }

    #[test]
    fn proxy_aligned_network_populates_geo_locale_webrtc_and_enforces_e10_timezone() {
        let policy = NetworkPolicy::default();
        let geo = ProxyGeoInput {
            exit_ip: Some("203.0.113.42".to_string()),
            country: Some("DE".to_string()),
            city: Some("Frankfurt".to_string()),
            timezone: Some("Europe/Berlin".to_string()),
            latitude: Some(50.1109),
            longitude: Some(8.6821),
        };
        let resolved = ProxyAlignedNetwork::resolve(&policy, Some(&geo));
        assert_eq!(resolved.timezone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(resolved.latitude, Some(50.1109));
        assert_eq!(resolved.longitude, Some(8.6821));
        assert_eq!(resolved.accuracy, Some(50.0));
        assert_eq!(resolved.locale_language.as_deref(), Some("de"));
        assert_eq!(resolved.locale_region.as_deref(), Some("DE"));
        assert_eq!(resolved.navigator_language.as_deref(), Some("de-DE"));
        assert_eq!(
            resolved.accept_language.as_deref(),
            Some("de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7")
        );
        assert_eq!(resolved.webrtc_ipv4.as_deref(), Some("203.0.113.42"));
        assert!(resolved.webrtc_ipv6.is_none());
        assert!(resolved.network_ipv4_only);

        // Edge Case E10: geolocation without explicit timezone STILL sets explicit timezone
        let geo_no_tz = ProxyGeoInput {
            exit_ip: Some("198.51.100.7".to_string()),
            country: Some("JP".to_string()),
            city: None,
            timezone: None,
            latitude: Some(35.6762),
            longitude: Some(139.6503),
        };
        let r_jp = ProxyAlignedNetwork::resolve(&policy, Some(&geo_no_tz));
        assert_eq!(r_jp.timezone.as_deref(), Some("Asia/Tokyo"));

        // Manual geolocation override with no country/proxy STILL sets Etc/UTC timezone
        let manual_geo_policy = NetworkPolicy {
            geolocation_override: Some(GeoCoords {
                latitude: 40.7128,
                longitude: -74.0060,
                accuracy: Some(25.0),
            }),
            ..NetworkPolicy::default()
        };
        let r_utc = ProxyAlignedNetwork::resolve(&manual_geo_policy, None);
        assert_eq!(r_utc.timezone.as_deref(), Some("Etc/UTC"));
        assert_eq!(r_utc.accuracy, Some(25.0));

        // IPv6 exit IP respects webrtc_ipv4_only
        let ipv6_geo = ProxyGeoInput {
            exit_ip: Some("2001:db8::1".to_string()),
            country: Some("US".to_string()),
            city: None,
            timezone: Some("America/New_York".to_string()),
            latitude: None,
            longitude: None,
        };
        let r_v4_only = ProxyAlignedNetwork::resolve(&policy, Some(&ipv6_geo));
        assert!(r_v4_only.webrtc_ipv6.is_none());

        let v6_allowed = NetworkPolicy {
            webrtc_ipv4_only: false,
            ..NetworkPolicy::default()
        };
        let r_v6 = ProxyAlignedNetwork::resolve(&v6_allowed, Some(&ipv6_geo));
        assert_eq!(r_v6.webrtc_ipv6.as_deref(), Some("2001:db8::1"));
        assert!(!r_v6.network_ipv4_only);
    }

    #[test]
    fn country_table_covers_at_least_65_countries_and_normalizes_uk() {
        assert!(COUNTRY_LOCALE_TABLE.len() >= 65);
        assert_eq!(country_default_locale("uk").map(|c| c.country), Some("GB"));
        assert_eq!(
            country_default_locale("tw").and_then(|c| c.script),
            Some("Hant")
        );
        assert_eq!(
            country_default_locale("cn").and_then(|c| c.script),
            Some("Hans")
        );
    }

    #[test]
    fn resolve_kernel_resources_dir_prefers_camoucat_bundle_and_keeps_camoufox_fallback() {
        for bundle in ["Camoucat.app", "Camoufox.app"] {
            let kernel_dir = tempfile::tempdir().expect("kernel tempdir");
            let res = kernel_dir
                .path()
                .join(bundle)
                .join("Contents")
                .join("Resources");
            fs::create_dir_all(&res).expect("mkdir resources");
            assert_eq!(
                resolve_kernel_resources_dir(kernel_dir.path()),
                res,
                "{bundle}"
            );
        }

        let both = tempfile::tempdir().expect("both tempdir");
        for bundle in ["Camoucat.app", "Camoufox.app"] {
            fs::create_dir_all(both.path().join(bundle).join("Contents").join("Resources"))
                .expect("mkdir");
        }
        assert!(
            resolve_kernel_resources_dir(both.path()).starts_with(both.path().join("Camoucat.app"))
        );

        let flat = tempfile::tempdir().expect("flat tempdir");
        assert_eq!(resolve_kernel_resources_dir(flat.path()), flat.path());
    }

    #[test]
    fn assembler_appends_ubo_when_enabled_deduplicates_addons_and_filters_overrides() {
        let kernel_dir = tempfile::tempdir().expect("kernel tempdir");
        let mac_res = kernel_dir
            .path()
            .join("Camoufox.app")
            .join("Contents")
            .join("Resources");
        fs::create_dir_all(mac_res.join("addons").join("UBO")).expect("mkdir ubo");

        let mut fp = sample_fingerprint("macos-m2-16g");
        fp.custom_overrides = json!({
            "debug": false,
            "canvas:seed": 999,
            "unknown:key": "ignored"
        });
        let ext_a = PathBuf::from("/tmp/ext-a");
        let mounted = vec![ext_a.clone(), ext_a.clone()];

        let assembled = FingerprintAssembler::assemble(&AssembleRequest {
            fingerprint: &fp,
            kernel_firefox_major: Some(161),
            kernel_resources_dir: Some(kernel_dir.path()),
            ubo_addon_dir: None,
            ubo_enabled: true,
            mounted_extension_dirs: &mounted,
            proxy_geo: None,
        })
        .expect("assemble should succeed");

        assert_eq!(assembled.ua_synced_to_firefox_major, Some(161));
        assert!(assembled.camou_config["navigator.userAgent"]
            .as_str()
            .expect("ua")
            .contains("Firefox/161.0"));
        assert_eq!(assembled.camou_config["debug"], json!(false));
        assert!(assembled.camou_config.get("canvas:seed").is_none());
        assert!(assembled.camou_config.get("unknown:key").is_none());

        let addons = assembled.camou_config["addons"]
            .as_array()
            .expect("addons array");
        assert_eq!(addons.len(), 2);
        assert_eq!(addons[0], json!("/tmp/ext-a"));
        assert_eq!(
            addons[1],
            json!(mac_res
                .join("addons")
                .join("UBO")
                .to_string_lossy()
                .to_string())
        );

        assert_eq!(assembled.filtered_keys.len(), 2);
        assert_eq!(assembled.filtered_keys[0].key, "canvas:seed");
        assert_eq!(
            assembled.filtered_keys[0].reason,
            FilteredKeyReason::Removed
        );
        assert_eq!(assembled.filtered_keys[1].key, "unknown:key");
        assert_eq!(
            assembled.filtered_keys[1].reason,
            FilteredKeyReason::Unknown
        );

        // When ubo_enabled == false, UBO MUST NOT be appended
        let no_ubo = FingerprintAssembler::assemble(&AssembleRequest {
            fingerprint: &fp,
            kernel_firefox_major: Some(161),
            kernel_resources_dir: Some(kernel_dir.path()),
            ubo_addon_dir: None,
            ubo_enabled: false,
            mounted_extension_dirs: &[ext_a],
            proxy_geo: None,
        })
        .expect("assemble without uBO");
        assert_eq!(no_ubo.camou_config["addons"], json!(["/tmp/ext-a"]));
    }

    #[test]
    fn assembler_rejects_type_mismatched_custom_overrides() {
        let mut fp = sample_fingerprint("linux-rtx3060-16g");
        fp.target_os = TargetOs::Linux;
        fp.custom_overrides = json!({
            "screen.width": "1920"
        });

        let err = FingerprintAssembler::assemble(&AssembleRequest {
            fingerprint: &fp,
            kernel_firefox_major: Some(159),
            kernel_resources_dir: None,
            ubo_addon_dir: None,
            ubo_enabled: false,
            mounted_extension_dirs: &[],
            proxy_geo: None,
        })
        .expect_err("type mismatch must fail");

        assert_eq!(err.code, ErrorCode::InvalidFingerprintOverride);
        assert_eq!(
            err.params.get("key").map(String::as_str),
            Some("screen.width")
        );
        assert_eq!(
            err.params.get("expected_type").map(String::as_str),
            Some("uint")
        );
    }

    #[test]
    fn auto_proxy_align_false_never_leaks_proxy_country_default_timezone() {
        let la_proxy = ProxyGeoInput {
            exit_ip: Some("203.0.113.55".to_string()),
            country: Some("US".to_string()),
            city: Some("Los Angeles".to_string()),
            timezone: Some("America/Los_Angeles".to_string()),
            latitude: Some(34.0522),
            longitude: Some(-118.2437),
        };
        let policy_disabled = NetworkPolicy {
            auto_proxy_align: false,
            ..NetworkPolicy::default()
        };
        let r1 = ProxyAlignedNetwork::resolve(&policy_disabled, Some(&la_proxy));
        assert!(r1.timezone.is_none());
        assert!(r1.latitude.is_none());
        assert!(r1.longitude.is_none());
        assert!(r1.locale_region.is_none());
        assert!(r1.webrtc_ipv4.is_none());

        // Manual geolocation with auto_proxy_align=false + DE proxy MUST NOT leak Europe/Berlin
        let de_proxy = ProxyGeoInput {
            exit_ip: Some("198.51.100.9".to_string()),
            country: Some("DE".to_string()),
            city: Some("Berlin".to_string()),
            timezone: Some("Europe/Berlin".to_string()),
            latitude: Some(52.52),
            longitude: Some(13.405),
        };
        let policy_manual_tokyo = NetworkPolicy {
            auto_proxy_align: false,
            geolocation_override: Some(GeoCoords {
                latitude: 35.6762,
                longitude: 139.6503,
                accuracy: None,
            }),
            ..NetworkPolicy::default()
        };
        let r2 = ProxyAlignedNetwork::resolve(&policy_manual_tokyo, Some(&de_proxy));
        assert_eq!(r2.timezone.as_deref(), Some("Etc/UTC"));
        assert_eq!(r2.latitude, Some(35.6762));
        assert_eq!(r2.longitude, Some(139.6503));
        assert!(r2.locale_region.is_none());
        assert!(r2.webrtc_ipv4.is_none());
    }

    #[test]
    fn assembler_enforces_e10_post_condition_after_custom_overrides_and_dedups_trailing_slashes() {
        // Case 1: custom_overrides injects geolocation without timezone -> Etc/UTC injected
        let mut fp = sample_fingerprint("win11-rtx3060-16g");
        fp.custom_overrides = json!({
            "geolocation:latitude": 40.7128,
            "geolocation:longitude": -74.0060,
            "addons": ["/tmp/ext-a", "/tmp/ext-b\\", "/"]
        });
        let mounted = vec![PathBuf::from("/tmp/ext-a/"), PathBuf::from("/tmp/ext-b")];
        let assembled = FingerprintAssembler::assemble(&AssembleRequest {
            fingerprint: &fp,
            kernel_firefox_major: Some(159),
            kernel_resources_dir: None,
            ubo_addon_dir: None,
            ubo_enabled: false,
            mounted_extension_dirs: &mounted,
            proxy_geo: None,
        })
        .expect("assemble with custom geo overrides");
        assert_eq!(assembled.camou_config["timezone"], json!("Etc/UTC"));
        assert_eq!(
            assembled.resolved_network.timezone.as_deref(),
            Some("Etc/UTC")
        );
        assert_eq!(
            assembled.camou_config["addons"],
            json!(["/tmp/ext-a", "/tmp/ext-b", "/"])
        );

        // Case 2: geolocation_override + custom_overrides blank timezone "" -> restored from resolved_network
        let mut fp2 = sample_fingerprint("win11-rtx3060-16g");
        fp2.network_policy.geolocation_override = Some(GeoCoords {
            latitude: 37.7749,
            longitude: -122.4194,
            accuracy: Some(25.0),
        });
        fp2.network_policy.locale_region_override = Some("JP".to_string());
        fp2.custom_overrides = json!({ "timezone": "   " });

        let assembled2 = FingerprintAssembler::assemble(&AssembleRequest {
            fingerprint: &fp2,
            kernel_firefox_major: Some(159),
            kernel_resources_dir: None,
            ubo_addon_dir: None,
            ubo_enabled: false,
            mounted_extension_dirs: &[],
            proxy_geo: None,
        })
        .expect("assemble with blank tz override");
        assert_eq!(assembled2.camou_config["timezone"], json!("Asia/Tokyo"));
        assert_eq!(
            assembled2.resolved_network.timezone.as_deref(),
            Some("Asia/Tokyo")
        );
    }

    #[test]
    fn assemble_omits_preset_window_geometry_keys_by_default_while_preserving_core_fingerprints() {
        let fp = sample_fingerprint("win11-rtx4060-16g");
        // Stored hardware preset retains its full reference geometry for HardwarePreset mode.
        assert_eq!(fp.hardware.properties["window.outerWidth"], json!(1600));
        assert_eq!(fp.hardware.properties["window.outerHeight"], json!(980));
        assert_eq!(fp.hardware.properties["window.screenX"], json!(64));

        let assembled = FingerprintAssembler::assemble(&AssembleRequest {
            fingerprint: &fp,
            kernel_firefox_major: Some(159),
            kernel_resources_dir: None,
            ubo_addon_dir: None,
            ubo_enabled: false,
            mounted_extension_dirs: &[],
            proxy_geo: None,
        })
        .expect("assemble default preset");

        let obj = assembled
            .camou_config
            .as_object()
            .expect("camou_config object");
        for key in HARDWARE_WINDOW_GEOMETRY_KEYS {
            assert!(
                !obj.contains_key(key),
                "default CAMOU_CONFIG must omit {key} to avoid Camoufox 5s window lock"
            );
        }

        // Core screen, DPR, navigator, WebGL, Audio, CPU, fonts, and voices stay intact.
        assert_eq!(obj["screen.width"], json!(2048));
        assert_eq!(obj["screen.height"], json!(1152));
        assert_eq!(obj["screen.availWidth"], json!(2048));
        assert_eq!(obj["screen.availHeight"], json!(1104));
        assert_eq!(obj["screen.colorDepth"], json!(24));
        assert_eq!(obj["window.devicePixelRatio"], json!(1.25));
        assert!(obj.contains_key("navigator.userAgent"));
        assert!(obj.contains_key("webGl:renderer"));
        assert!(obj.contains_key("AudioContext:sampleRate"));
        assert!(obj.contains_key("fonts"));
        assert!(obj.contains_key("voices"));
        assert!(obj.contains_key("cpu:manufacturer"));
    }

    #[test]
    fn assemble_preserves_explicit_window_geometry_custom_overrides() {
        let mut fp = sample_fingerprint("win11-rtx3060-16g");
        fp.custom_overrides = json!({
            "window.outerWidth": 1280,
            "window.outerHeight": 720,
            "window.screenX": 0,
            "window.screenY": -20
        });

        let assembled = FingerprintAssembler::assemble(&AssembleRequest {
            fingerprint: &fp,
            kernel_firefox_major: Some(159),
            kernel_resources_dir: None,
            ubo_addon_dir: None,
            ubo_enabled: false,
            mounted_extension_dirs: &[],
            proxy_geo: None,
        })
        .expect("assemble with explicit window overrides");

        let obj = assembled
            .camou_config
            .as_object()
            .expect("camou_config object");
        assert_eq!(obj["window.outerWidth"], json!(1280));
        assert_eq!(obj["window.outerHeight"], json!(720));
        assert_eq!(obj["window.screenX"], json!(0));
        assert_eq!(obj["window.screenY"], json!(-20));
        // Non-overridden window keys remain omitted.
        assert!(!obj.contains_key("window.innerWidth"));
        assert!(!obj.contains_key("window.innerHeight"));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_kernel_resources_dir_rejects_symlinked_macos_bundle_components() {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().expect("outside");
        let kernel_dir = tempfile::tempdir().expect("kernel");
        let contents = kernel_dir.path().join("Camoufox.app").join("Contents");
        fs::create_dir_all(&contents).expect("mkdir contents");
        symlink(outside.path(), contents.join("Resources")).expect("symlink resources");

        assert_eq!(
            resolve_kernel_resources_dir(kernel_dir.path()),
            kernel_dir.path().to_path_buf()
        );
    }
}
