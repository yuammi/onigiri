//! Pure, deterministic Chromium CLI launch-flag builder across pluggable Chromium
//! anti-detect dialects (`Apostate` / `AliasMode`, `FingerprintChromium`, `Ovobrowser`,
//! and `Vanilla`), Chrome reduced UA helpers, and custom `addons` override detection.
//!
//! Performs **zero** OS or `sysinfo` I/O — callers pass probed [`HostHardwareLimits`]
//! from `cfm-domain` so every function here stays pure and unit-testable.

use std::net::Ipv4Addr;

use cfm_domain::models::{
    ChromiumDialect, HostHardwareLimits, PinnedHardware, ProfileFingerprint, TargetOs,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use specta::Type;
use uuid::Uuid;

use crate::assembler::{normalize_iso2, ResolvedNetworkAlignment};

/// Standard Chromium `navigator.deviceMemory` buckets (in GiB, sorted ascending).
const DEVICE_MEMORY_BUCKETS_GB: [u32; 4] = [1, 2, 4, 8];

/// W3C Device Memory API ceiling reported by real Chromium on all >= 8 GiB desktop hardware.
const MAX_CHROMIUM_DEVICE_MEMORY_GB: u32 = 8;

/// Safe bounds for AliasMode `--force-device-scale-factor` HiDPI emission.
const MIN_OVERRIDE_SCALE_FACTOR: f64 = 0.5;
const MIN_HOST_SCALE_FACTOR: f64 = 1.0;
const MAX_DEVICE_SCALE_FACTOR: f64 = 4.0;

/// Safe fallback hardware parameters when `PinnedHardware` omits a property.
const DEFAULT_LOGICAL_CORES: u32 = 8;
const DEFAULT_MEMORY_GB: u32 = 8;
const DEFAULT_SCREEN_WIDTH: u32 = 1920;
const DEFAULT_SCREEN_HEIGHT: u32 = 1080;
const DEFAULT_GEO_ACCURACY_METERS: f64 = 50.0;

/// Exact single-argument host resolver rule forcing all non-loopback DNS through SOCKS5 (`ATYP=0x03`).
/// Passed as a raw OS argv entry without shell quotes around the value.
const HOST_RESOLVER_RULES_ARG: &str = "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1";

/// Structured diagnostic emitted when a requested Chromium fingerprint value is clamped
/// or omitted to prevent upstream launch refusal (e.g. Apostate `exit 1` guards).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ClampingWarning {
    pub field: String,
    pub requested: String,
    pub clamped_to: String,
    pub reason: String,
}

/// Complete, pure input bundle for [`build_chromium_launch_flags`].
#[derive(Debug, Clone)]
pub struct ChromiumFlagInput<'a> {
    pub profile_id: Uuid,
    pub fingerprint: &'a ProfileFingerprint,
    pub resolved_network: Option<&'a ResolvedNetworkAlignment>,
    pub host_limits: HostHardwareLimits,
    pub dialect: ChromiumDialect,
    /// Optional upstream repository slug (e.g. `"heretic-tech/apostate"` or
    /// `"aliasmode/aliasmode-chromium"`). Any slug containing `"aliasmode"` enables
    /// AliasMode-specific `--fingerprint-gpu-host` and `--fingerprint-geolocation` flags.
    pub source_repo: Option<&'a str>,
    /// Local loopback SOCKS5 bridge port; when `Some(port)`, unified network leak defense
    /// flags are appended across **all** dialects (including [`ChromiumDialect::Vanilla`]).
    pub bridge_port: Option<u16>,
    /// Target launch window size `(width, height)` in logical CSS pixels.
    pub window_size: (u32, u32),
    /// Controls canvas/WebGL/audio/rect/font noise injection across supported dialects.
    /// On [`ChromiumDialect::Apostate`], `--fingerprint-noise` is strictly presence-only
    /// (passing `=false` enables noise), so the flag is omitted entirely when `false`.
    pub enable_noise: bool,
    /// Host operating system used to determine when same-OS `--fingerprint-gpu-host`
    /// is safe on AliasMode kernels.
    pub host_os: Option<TargetOs>,
    /// Optional host primary display scale factor (e.g. `1.25`, `1.5`, `2.0` on HiDPI/4K).
    /// Used on AliasMode Chromium (`--force-device-scale-factor` patch) so web contents
    /// rasterize at native HiDPI sharpness instead of blurry 1x upscaling.
    pub host_scale_factor: Option<f64>,
}

/// Built Chromium CLI argument list, clamping warnings, and launch window dimensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ChromiumLaunchFlags {
    pub args: Vec<String>,
    pub warnings: Vec<ClampingWarning>,
    pub window_size: (u32, u32),
}

#[derive(Debug, Clone)]
struct ExtractedHardware {
    logical_cores: u32,
    memory_gb: u32,
    screen_width: u32,
    screen_height: u32,
    webgl_vendor: Option<String>,
    webgl_renderer: Option<String>,
}

#[derive(Debug, Clone)]
enum ExplicitGpuOverride {
    None,
    Incomplete {
        vendor: Option<String>,
        renderer: Option<String>,
    },
    Pair {
        vendor: String,
        renderer: String,
    },
}

impl ExplicitGpuOverride {
    const fn is_present(&self) -> bool {
        !matches!(self, Self::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GpuVendorFamily {
    Nvidia,
    Amd,
    Intel,
    Apple,
    Qualcomm,
    Software,
}

/// Builds deterministic Chromium CLI launch flags for the selected [`ChromiumDialect`],
/// applying strict anti-`exit 1` clamping against `input.host_limits` and `input.window_size`
/// plus unified SOCKS5 DNS/QUIC/WebRTC leak defenses whenever `input.bridge_port` is `Some`.
///
/// Guarantees that returned `args` **never** contain `--remote-allow-origins` or
/// `--remote-debugging-port`.
pub fn build_chromium_launch_flags(input: ChromiumFlagInput<'_>) -> ChromiumLaunchFlags {
    let hw = extract_hardware(&input.fingerprint.hardware);
    let target_os = input.fingerprint.target_os;
    let platform = target_os.as_str();
    let locale_tag = resolve_locale_tag(input.resolved_network);
    let timezone = input
        .resolved_network
        .and_then(|net| sanitize_timezone(net.timezone.as_deref()));
    let webrtc_ipv4 = resolve_webrtc_ipv4(input.resolved_network);

    let host_cores_cap = input.host_limits.logical_cores.max(1);
    let clamped_cores = hw.logical_cores.min(host_cores_cap).max(1);

    let host_mem_cap = input.host_limits.total_memory_gb.max(1);
    let clamped_memory_gb = clamp_device_memory_gb(hw.memory_gb, host_mem_cap);

    let clamped_screen_w = hw.screen_width.max(input.window_size.0).max(1);
    let clamped_screen_h = hw.screen_height.max(input.window_size.1).max(1);

    let mut args = Vec::new();
    let mut warnings = Vec::new();

    match input.dialect {
        ChromiumDialect::Apostate => {
            if clamped_cores != hw.logical_cores {
                warnings.push(ClampingWarning {
                    field: "hardware_concurrency".to_string(),
                    requested: hw.logical_cores.to_string(),
                    clamped_to: clamped_cores.to_string(),
                    reason: format!(
                        "clamped to valid range 1..={host_cores_cap} for host logical cores"
                    ),
                });
            }
            let effective_requested_mem = hw.memory_gb.min(MAX_CHROMIUM_DEVICE_MEMORY_GB);
            if clamped_memory_gb != effective_requested_mem {
                let reason = if effective_requested_mem > host_mem_cap {
                    format!(
                        "clamped to host memory ceiling ({host_mem_cap} GiB) and snapped to standard Chromium deviceMemory bucket [1, 2, 4, 8]"
                    )
                } else {
                    "snapped down to standard Chromium navigator.deviceMemory bucket [1, 2, 4, 8]"
                        .to_string()
                };
                warnings.push(ClampingWarning {
                    field: "device_memory".to_string(),
                    requested: effective_requested_mem.to_string(),
                    clamped_to: clamped_memory_gb.to_string(),
                    reason,
                });
            }
            if clamped_screen_w != hw.screen_width {
                warnings.push(ClampingWarning {
                    field: "screen_width".to_string(),
                    requested: hw.screen_width.to_string(),
                    clamped_to: clamped_screen_w.to_string(),
                    reason: format!(
                        "bumped to at least launch window width ({})",
                        input.window_size.0
                    ),
                });
            }
            if clamped_screen_h != hw.screen_height {
                warnings.push(ClampingWarning {
                    field: "screen_height".to_string(),
                    requested: hw.screen_height.to_string(),
                    clamped_to: clamped_screen_h.to_string(),
                    reason: format!(
                        "bumped to at least launch window height ({})",
                        input.window_size.1
                    ),
                });
            }

            let seed = apostate_seed(input.profile_id);
            args.push(format!("--fingerprint={seed}"));
            args.push(format!("--fingerprint-platform={platform}"));
            args.push(format!(
                "--fingerprint-hardware-concurrency={clamped_cores}"
            ));
            args.push(format!("--fingerprint-device-memory={clamped_memory_gb}"));
            args.push(format!("--fingerprint-screen-width={clamped_screen_w}"));
            args.push(format!("--fingerprint-screen-height={clamped_screen_h}"));

            // CRITICAL: NEVER emit `--lang` on Apostate (upstream ignores it and warns).
            if let Some(ref tag) = locale_tag {
                args.push(format!("--fingerprint-locale={tag}"));
            }
            if let Some(ref tz) = timezone {
                args.push(format!("--fingerprint-timezone={tz}"));
            }

            // CRITICAL: `--fingerprint-noise` is strictly presence-only in Apostate;
            // passing `--fingerprint-noise=false` ENABLES noise at runtime.
            if input.enable_noise {
                args.push("--fingerprint-noise".to_string());
            }

            if let Some(ref ipv4) = webrtc_ipv4 {
                args.push(format!("--fingerprint-webrtc-ip={ipv4}"));
            }
            args.push("--fingerprint-webrtc-udp=block".to_string());

            let is_aliasmode = is_aliasmode_repo(input.source_repo);
            let explicit_gpu = extract_explicit_gpu_override(&input.fingerprint.custom_overrides);

            if is_aliasmode && input.host_os == Some(target_os) && !explicit_gpu.is_present() {
                args.push("--fingerprint-gpu-host".to_string());
            } else {
                emit_apostate_gpu_flags(target_os, &explicit_gpu, &hw, &mut args, &mut warnings);
            }

            if is_aliasmode {
                if let Some((lat, lon, acc)) = resolve_geolocation(input.resolved_network) {
                    args.push(format!("--fingerprint-geolocation={lat},{lon},{acc}"));
                }
                if let Some(scale) = resolve_aliasmode_device_scale_factor(
                    target_os,
                    &input.fingerprint.custom_overrides,
                    input.host_scale_factor,
                ) {
                    args.push(format!("--force-device-scale-factor={scale}"));
                }
            }

            debug_assert!(
                !args
                    .iter()
                    .any(|a| a == "--lang" || a.starts_with("--lang=")),
                "Apostate must never receive --lang"
            );
            debug_assert!(
                !args.iter().any(|a| a.starts_with("--fingerprint-noise=")),
                "Apostate --fingerprint-noise is strictly presence-only"
            );
            debug_assert!(
                input.enable_noise || !args.iter().any(|a| a == "--fingerprint-noise"),
                "Apostate --fingerprint-noise must be omitted when enable_noise is false"
            );
        }
        ChromiumDialect::FingerprintChromium => {
            if clamped_cores != hw.logical_cores {
                warnings.push(ClampingWarning {
                    field: "hardware_concurrency".to_string(),
                    requested: hw.logical_cores.to_string(),
                    clamped_to: clamped_cores.to_string(),
                    reason: format!(
                        "clamped to valid range 1..={host_cores_cap} for host logical cores"
                    ),
                });
            }

            let seed = positive_i32_seed(input.profile_id);
            args.push(format!("--fingerprint={seed}"));
            args.push(format!("--fingerprint-platform={platform}"));
            args.push("--fingerprint-brand=Chrome".to_string());
            args.push(format!(
                "--fingerprint-hardware-concurrency={clamped_cores}"
            ));

            if let Some(ref tag) = locale_tag {
                args.push(format!("--lang={tag}"));
            }
            if let Some(ref tz) = timezone {
                args.push(format!("--timezone={tz}"));
            }
            args.push("--disable-non-proxied-udp".to_string());

            if !input.enable_noise {
                args.push("--disable-spoofing=canvas,audio,font,clientrects".to_string());
            }
        }
        ChromiumDialect::Ovobrowser => {
            let seed = positive_i32_seed(input.profile_id);
            args.push(format!("--fingerprint={seed}"));
            args.push(format!("--fingerprint-platform={platform}"));

            if let Some(ref tag) = locale_tag {
                args.push(format!("--lang={tag}"));
            }
            if let Some(ref tz) = timezone {
                args.push(format!("--timezone={tz}"));
            }
            if input.enable_noise {
                args.push(format!("--fingerprint-canvas={seed}"));
                args.push(format!("--fingerprint-webgl={seed}"));
                args.push(format!("--fingerprint-audio={seed}"));
                args.push(format!("--fingerprint-rects={seed}"));
                args.push(format!("--fingerprint-font={seed}"));
            }
        }
        ChromiumDialect::Vanilla => {
            // Zero spoofing flags on ungoogled-chromium / stock Chromium.
        }
    }

    // Unified network leak defense across ALL dialects when routed through loopback SOCKS5 bridge.
    if let Some(port) = input.bridge_port {
        args.push(format!("--proxy-server=socks5://127.0.0.1:{port}"));
        args.push(HOST_RESOLVER_RULES_ARG.to_string());
        args.push("--disable-quic".to_string());
        args.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string());
    }

    // Hard security invariant: never expose unrestricted CDP origins or fixed debug ports here.
    args.retain(|arg| !is_forbidden_chromium_arg(arg));
    assert!(
        !args.iter().any(|arg| is_forbidden_chromium_arg(arg)),
        "Chromium launch args violated forbidden CDP flag invariant"
    );

    ChromiumLaunchFlags {
        args,
        warnings,
        window_size: input.window_size,
    }
}

/// Builds a reduced desktop Chrome User-Agent string matching Chromium 155+ format.
pub fn build_chromium_user_agent(target_os: TargetOs, chromium_major: u32) -> String {
    let os_token = match target_os {
        TargetOs::Windows => "Windows NT 10.0; Win64; x64",
        TargetOs::Macos => "Macintosh; Intel Mac OS X 10_15_7",
        TargetOs::Linux => "X11; Linux x86_64",
    };
    format!(
        "Mozilla/5.0 ({os_token}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chromium_major}.0.0.0 Safari/537.36"
    )
}

/// Updates `navigator.userAgent`, `navigator.appVersion`, and (when present) `headers.User-Agent`
/// inside a Chromium profile's [`PinnedHardware::properties`] to match `chromium_major`.
///
/// Call only for Chromium-engine profiles; Camoufox/Firefox profiles continue using
/// [`crate::sync_pinned_hardware_ua`]. Returns `false` without mutating when `chromium_major == 0`
/// or when all target keys already match.
pub fn sync_pinned_hardware_chromium_ua(
    hardware: &mut PinnedHardware,
    chromium_major: u32,
) -> bool {
    if chromium_major == 0 {
        return false;
    }

    let target_ua = build_chromium_user_agent(hardware.target_os, chromium_major);
    let target_app_version = target_ua
        .strip_prefix("Mozilla/")
        .unwrap_or(&target_ua)
        .to_string();

    let mut changed = false;

    for (key, desired) in [
        ("navigator.userAgent", &target_ua),
        ("navigator.appVersion", &target_app_version),
    ] {
        let needs_update = hardware
            .properties
            .get(key)
            .and_then(Value::as_str)
            .is_none_or(|existing| existing != desired.as_str());
        if needs_update {
            hardware
                .properties
                .insert(key.to_string(), Value::String(desired.clone()));
            changed = true;
        }
    }

    if let Some(existing_header) = hardware.properties.get_mut("headers.User-Agent") {
        let needs_update = existing_header
            .as_str()
            .is_none_or(|s| s != target_ua.as_str());
        if needs_update {
            *existing_header = Value::String(target_ua);
            changed = true;
        }
    }

    changed
}

/// Returns `true` if `custom_overrides` is a JSON object containing a non-empty `"addons"`
/// entry (used for M0 extension integrity bypass warning when raw `addons` overrides are present).
pub fn has_custom_addon_override(custom_overrides: &Value) -> bool {
    let Some(val) = custom_overrides
        .as_object()
        .and_then(|obj| obj.get("addons"))
    else {
        return false;
    };

    match val {
        Value::Null => false,
        Value::Array(items) => items.iter().any(|item| match item {
            Value::Null => false,
            Value::String(s) => !s.trim().is_empty(),
            _ => true,
        }),
        Value::String(s) => !s.trim().is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

fn apostate_seed(profile_id: Uuid) -> String {
    let simple = profile_id.simple().to_string();
    format!("onigiri-{}", &simple[..16])
}

fn positive_i32_seed(profile_id: Uuid) -> i32 {
    let b = profile_id.as_bytes();
    let folded = u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        ^ u32::from_be_bytes([b[4], b[5], b[6], b[7]])
        ^ u32::from_be_bytes([b[8], b[9], b[10], b[11]])
        ^ u32::from_be_bytes([b[12], b[13], b[14], b[15]]);
    let clamped = (folded & 0x7FFF_FFFF).max(1);
    i32::try_from(clamped).unwrap_or(1)
}

fn clamp_device_memory_gb(requested_gb: u32, host_total_memory_gb: u32) -> u32 {
    let ceiling = requested_gb.min(host_total_memory_gb.max(1));
    DEVICE_MEMORY_BUCKETS_GB
        .iter()
        .copied()
        .rev()
        .find(|&bucket| bucket <= ceiling)
        .unwrap_or(1)
}

fn extract_u32_prop(props: &serde_json::Map<String, Value>, key: &str) -> Option<u32> {
    props
        .get(key)
        .and_then(Value::as_u64)
        .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
}

fn extract_hardware(hardware: &PinnedHardware) -> ExtractedHardware {
    let props = &hardware.properties;

    let logical_cores = extract_u32_prop(props, "navigator.hardwareConcurrency")
        .or_else(|| extract_u32_prop(props, "hardwareConcurrency"))
        .unwrap_or(DEFAULT_LOGICAL_CORES);

    let memory_gb = if hardware.memory_gb > 0 {
        hardware.memory_gb
    } else {
        extract_u32_prop(props, "navigator.deviceMemory")
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MEMORY_GB)
    };

    let screen_width = extract_u32_prop(props, "screen.width").unwrap_or(DEFAULT_SCREEN_WIDTH);
    let screen_height = extract_u32_prop(props, "screen.height").unwrap_or(DEFAULT_SCREEN_HEIGHT);

    let webgl_vendor = sanitize_flag_str(props.get("webGl:vendor").and_then(Value::as_str));
    let webgl_renderer = sanitize_flag_str(props.get("webGl:renderer").and_then(Value::as_str));

    ExtractedHardware {
        logical_cores,
        memory_gb,
        screen_width,
        screen_height,
        webgl_vendor,
        webgl_renderer,
    }
}

fn extract_explicit_gpu_override(custom_overrides: &Value) -> ExplicitGpuOverride {
    let Some(obj) = custom_overrides.as_object() else {
        return ExplicitGpuOverride::None;
    };
    let vendor = sanitize_flag_str(obj.get("webGl:vendor").and_then(Value::as_str));
    let renderer = sanitize_flag_str(obj.get("webGl:renderer").and_then(Value::as_str));

    match (vendor, renderer) {
        (Some(v), Some(r)) => ExplicitGpuOverride::Pair {
            vendor: v,
            renderer: r,
        },
        (None, None) => ExplicitGpuOverride::None,
        (v, r) => ExplicitGpuOverride::Incomplete {
            vendor: v,
            renderer: r,
        },
    }
}

/// Emits `--fingerprint-gpu-vendor` / `--fingerprint-gpu-renderer` for Apostate **only**
/// when explicitly overridden in `custom_overrides` and coherent with `target_os`.
///
/// Built-in `PresetCatalog` WebGL strings (`hardware.properties`) are intentionally not
/// forwarded verbatim to Apostate: live `v0.5.1` probes confirmed Apostate exits with code `1`
/// whenever `--fingerprint-gpu-vendor`/`--fingerprint-gpu-renderer` is not an exact measured
/// member of the seed's selected capability anchor (e.g. Firefox `D3D11-32.0.15.6614` strings
/// or cross-vendor Intel/NVIDIA seeds). Omitting GPU flags lets Apostate pick a deterministic,
/// anchor-coherent measured GPU identity from `--fingerprint=<seed>`.
fn emit_apostate_gpu_flags(
    target_os: TargetOs,
    explicit_gpu: &ExplicitGpuOverride,
    hw: &ExtractedHardware,
    args: &mut Vec<String>,
    warnings: &mut Vec<ClampingWarning>,
) {
    match explicit_gpu {
        ExplicitGpuOverride::Pair { vendor, renderer } => {
            if is_gpu_coherent_for_target_os(target_os, vendor, renderer) {
                args.push(format!("--fingerprint-gpu-vendor={vendor}"));
                args.push(format!("--fingerprint-gpu-renderer={renderer}"));
            } else {
                warnings.push(ClampingWarning {
                    field: "gpu".to_string(),
                    requested: format!("{vendor} / {renderer}"),
                    clamped_to: "seed_anchor_default".to_string(),
                    reason: format!(
                        "GPU vendor/renderer is incompatible with target OS '{}' or vendor family; omitted to avoid Apostate exit 1",
                        target_os.as_str()
                    ),
                });
            }
        }
        ExplicitGpuOverride::Incomplete { vendor, renderer } => {
            let requested = format!(
                "{} / {}",
                vendor.as_deref().unwrap_or("<missing>"),
                renderer.as_deref().unwrap_or("<missing>")
            );
            warnings.push(ClampingWarning {
                field: "gpu".to_string(),
                requested,
                clamped_to: "seed_anchor_default".to_string(),
                reason: "both webGl:vendor and webGl:renderer must be non-empty for an explicit Apostate GPU override".to_string(),
            });
        }
        ExplicitGpuOverride::None => {
            // Keep extracted hardware fields validated/accounted for; intentionally defer
            // to Apostate's seed-deterministic measured anchor so preset Firefox/ANGLE strings
            // cannot trigger anchor-mismatch `exit 1`.
            let _ = (&hw.webgl_vendor, &hw.webgl_renderer);
        }
    }
}

fn is_aliasmode_repo(source_repo: Option<&str>) -> bool {
    source_repo.is_some_and(|repo| repo.to_ascii_lowercase().contains("aliasmode"))
}

fn resolve_aliasmode_device_scale_factor(
    target_os: TargetOs,
    custom_overrides: &Value,
    host_scale_factor: Option<f64>,
) -> Option<String> {
    if let Some(raw) = custom_overrides
        .as_object()
        .and_then(|obj| obj.get("window.devicePixelRatio"))
        .and_then(Value::as_f64)
    {
        if raw.is_finite() && (MIN_OVERRIDE_SCALE_FACTOR..=MAX_DEVICE_SCALE_FACTOR).contains(&raw) {
            return Some(format_scale_factor(raw));
        }
    }

    let host_scale = host_scale_factor.filter(|s| s.is_finite() && *s > 1.01)?;
    let clamped = host_scale.clamp(MIN_HOST_SCALE_FACTOR, MAX_DEVICE_SCALE_FACTOR);
    let effective = if target_os == TargetOs::Macos && clamped >= 1.5 {
        2.0
    } else {
        clamped
    };
    Some(format_scale_factor(effective))
}

fn format_scale_factor(scale: f64) -> String {
    // Snap to 0.05 increments so 1.25 / 1.5 / 1.75 / 2.0 format cleanly without float noise.
    let rounded_hundredths = ((scale * 20.0).round() * 5.0) as u32;
    let whole = rounded_hundredths / 100;
    let frac = rounded_hundredths % 100;
    if frac == 0 {
        format!("{whole}")
    } else if frac.is_multiple_of(10) {
        format!("{whole}.{}", frac / 10)
    } else {
        format!("{whole}.{frac:02}")
    }
}

fn classify_vendor_family(lower: &str) -> Option<GpuVendorFamily> {
    if lower.contains("swiftshader") || lower.contains("llvmpipe") || lower.contains("softpipe") {
        Some(GpuVendorFamily::Software)
    } else if lower.contains("apple") {
        Some(GpuVendorFamily::Apple)
    } else if lower.contains("nvidia") || lower.contains("geforce") || lower.contains("quadro") {
        Some(GpuVendorFamily::Nvidia)
    } else if lower.contains("amd")
        || lower.contains("radeon")
        || lower.contains("radeonsi")
        || lower == "ati"
        || lower.contains("ati ")
        || lower.contains("(ati")
    {
        Some(GpuVendorFamily::Amd)
    } else if lower.contains("intel")
        || lower.contains("iris")
        || lower.contains("uhd graphics")
        || lower.contains("hd graphics")
    {
        Some(GpuVendorFamily::Intel)
    } else if lower.contains("qualcomm") || lower.contains("adreno") {
        Some(GpuVendorFamily::Qualcomm)
    } else {
        None
    }
}

fn is_gpu_coherent_for_target_os(target_os: TargetOs, vendor: &str, renderer: &str) -> bool {
    let Some(v_clean) = sanitize_flag_str(Some(vendor)) else {
        return false;
    };
    let Some(r_clean) = sanitize_flag_str(Some(renderer)) else {
        return false;
    };

    let v = v_clean.to_ascii_lowercase();
    let r = r_clean.to_ascii_lowercase();
    let vf = classify_vendor_family(&v);
    let rf = classify_vendor_family(&r);

    // Reject contradicting hardware vendor families (e.g. NVIDIA vendor + Intel renderer).
    if let (Some(v_fam), Some(r_fam)) = (vf, rf) {
        if v_fam != r_fam {
            return false;
        }
    }

    match target_os {
        TargetOs::Windows => {
            if vf == Some(GpuVendorFamily::Apple) || rf == Some(GpuVendorFamily::Apple) {
                return false;
            }
            const FORBIDDEN_WIN: &[&str] = &[
                "metal",
                "mesa",
                "radeonsi",
                "llvmpipe",
                "softpipe",
                "/pcie/sse2",
                "opengl engine",
                "vulkan",
                "drm ",
                "linux",
                "x11",
            ];
            if FORBIDDEN_WIN.iter().any(|tok| r.contains(tok)) {
                return false;
            }
            matches!(
                vf.or(rf),
                Some(
                    GpuVendorFamily::Nvidia
                        | GpuVendorFamily::Amd
                        | GpuVendorFamily::Intel
                        | GpuVendorFamily::Qualcomm
                        | GpuVendorFamily::Software
                )
            ) || v.contains("microsoft")
                || v.contains("google")
        }
        TargetOs::Macos => {
            if matches!(
                vf,
                Some(GpuVendorFamily::Nvidia | GpuVendorFamily::Qualcomm)
            ) || matches!(
                rf,
                Some(GpuVendorFamily::Nvidia | GpuVendorFamily::Qualcomm)
            ) {
                return false;
            }
            if v.contains("microsoft") {
                return false;
            }
            const FORBIDDEN_MAC: &[&str] = &[
                "direct3d",
                "d3d11",
                "d3d9",
                "dxgi",
                "mesa",
                "radeonsi",
                "llvmpipe",
                "softpipe",
                "vulkan",
                "/pcie/sse2",
                "swiftshader",
                "windows",
                "linux",
            ];
            if FORBIDDEN_MAC.iter().any(|tok| r.contains(tok)) {
                return false;
            }
            matches!(
                vf.or(rf),
                Some(GpuVendorFamily::Apple | GpuVendorFamily::Intel | GpuVendorFamily::Amd)
            )
        }
        TargetOs::Linux => {
            if matches!(vf, Some(GpuVendorFamily::Apple | GpuVendorFamily::Qualcomm))
                || matches!(rf, Some(GpuVendorFamily::Apple | GpuVendorFamily::Qualcomm))
            {
                return false;
            }
            if v.contains("microsoft") {
                return false;
            }
            const FORBIDDEN_LINUX: &[&str] = &[
                "direct3d",
                "d3d11",
                "d3d9",
                "dxgi",
                "metal",
                "opengl engine",
                "windows",
            ];
            if FORBIDDEN_LINUX.iter().any(|tok| r.contains(tok)) {
                return false;
            }
            matches!(
                vf.or(rf),
                Some(
                    GpuVendorFamily::Nvidia
                        | GpuVendorFamily::Amd
                        | GpuVendorFamily::Intel
                        | GpuVendorFamily::Software
                )
            ) || v.contains("mesa")
                || v.contains("x.org")
                || v.contains("google")
        }
    }
}

fn sanitize_locale_tag(raw: Option<&str>) -> Option<String> {
    let clean = sanitize_flag_str(raw)?;
    let normalized = clean.replace('_', "-");
    if normalized.is_empty()
        || normalized.len() > 64
        || normalized.starts_with('-')
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(normalized)
}

fn sanitize_timezone(raw: Option<&str>) -> Option<String> {
    let clean = sanitize_flag_str(raw)?;
    if clean.is_empty()
        || clean.len() > 64
        || clean.starts_with('-')
        || clean.contains("..")
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'-' | b':'))
    {
        return None;
    }
    Some(clean)
}

fn resolve_locale_tag(network: Option<&ResolvedNetworkAlignment>) -> Option<String> {
    let net = network?;
    if let Some(normalized) = sanitize_locale_tag(net.locale_language.as_deref()) {
        if normalized.contains('-') {
            return Some(normalized);
        }
        if let Some(raw_region) = sanitize_locale_tag(net.locale_region.as_deref()) {
            let region = normalize_iso2(&raw_region).unwrap_or(raw_region);
            return Some(format!("{normalized}-{region}"));
        }
        return Some(normalized);
    }
    sanitize_locale_tag(net.navigator_language.as_deref())
}

fn resolve_webrtc_ipv4(network: Option<&ResolvedNetworkAlignment>) -> Option<String> {
    let raw = sanitize_flag_str(network?.webrtc_ipv4.as_deref())?;
    raw.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
}

fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

fn resolve_geolocation(network: Option<&ResolvedNetworkAlignment>) -> Option<(f64, f64, f64)> {
    let net = network?;
    let (lat, lon) = (net.latitude?, net.longitude?);
    if !lat.is_finite()
        || !lon.is_finite()
        || !(-90.0..=90.0).contains(&lat)
        || !(-180.0..=180.0).contains(&lon)
    {
        return None;
    }
    let acc = net
        .accuracy
        .filter(|a| a.is_finite() && *a > 0.0)
        .unwrap_or(DEFAULT_GEO_ACCURACY_METERS);
    Some((
        normalize_zero(lat),
        normalize_zero(lon),
        normalize_zero(acc),
    ))
}

fn is_forbidden_chromium_arg(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    lower.contains("--remote-allow-origins")
        || lower.contains("--remote-debugging-port")
        || lower.contains("--remote-debugging-address")
        || lower.contains("--remote-debugging-pipe")
        || lower.starts_with("-remote-allow-origins")
        || lower.starts_with("-remote-debugging-port")
        || lower.starts_with("-remote-debugging-address")
        || lower.starts_with("-remote-debugging-pipe")
}

fn sanitize_flag_str(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
        || is_forbidden_chromium_arg(trimmed)
    {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use cfm_domain::models::NetworkPolicy;
    use serde_json::{json, Map};

    use super::*;
    use crate::assembler::{ProxyAlignedNetwork, ProxyGeoInput};
    use crate::presets::PresetCatalog;

    fn sample_uuid() -> Uuid {
        Uuid::parse_str("01234567-89ab-cdef-0123-456789abcdef").expect("valid uuid")
    }

    fn make_fingerprint(
        target_os: TargetOs,
        cores: Option<u64>,
        memory_gb: u32,
        screen: Option<(u64, u64)>,
    ) -> ProfileFingerprint {
        let mut props = Map::new();
        if let Some(c) = cores {
            props.insert("navigator.hardwareConcurrency".into(), json!(c));
        }
        if let Some((w, h)) = screen {
            props.insert("screen.width".into(), json!(w));
            props.insert("screen.height".into(), json!(h));
        }
        ProfileFingerprint {
            profile_id: sample_uuid(),
            engine_type: "chromium".to_string(),
            preset_id: "test-preset".to_string(),
            target_os,
            hardware: PinnedHardware {
                preset_id: "test-preset".to_string(),
                target_os,
                os_version: "11".to_string(),
                display_label: "Test Device".to_string(),
                gpu_summary: "Test GPU".to_string(),
                memory_gb,
                properties: props,
            },
            network_policy: NetworkPolicy::default(),
            custom_overrides: json!({}),
            pinned_at: 0,
            revision: 1,
            updated_at: 0,
        }
    }

    fn base_input<'a>(
        fp: &'a ProfileFingerprint,
        dialect: ChromiumDialect,
    ) -> ChromiumFlagInput<'a> {
        ChromiumFlagInput {
            profile_id: sample_uuid(),
            fingerprint: fp,
            resolved_network: None,
            host_limits: HostHardwareLimits {
                logical_cores: 16,
                total_memory_gb: 32,
            },
            dialect,
            source_repo: Some("heretic-tech/apostate"),
            bridge_port: None,
            window_size: (1280, 720),
            enable_noise: false,
            host_os: Some(TargetOs::Windows),
            host_scale_factor: None,
        }
    }

    #[test]
    fn clamps_cpu_ram_and_screen_with_warnings() {
        let fp = make_fingerprint(TargetOs::Windows, Some(999), 512, Some((800, 600)));
        let mut input = base_input(&fp, ChromiumDialect::Apostate);
        input.host_limits = HostHardwareLimits {
            logical_cores: 18,
            total_memory_gb: 6,
        };
        input.window_size = (1280, 800);

        let out = build_chromium_launch_flags(input);
        assert_eq!(out.window_size, (1280, 800));
        assert!(out
            .args
            .contains(&"--fingerprint-hardware-concurrency=18".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-device-memory=4".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-screen-width=1280".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-screen-height=800".to_string()));

        assert_eq!(out.warnings.len(), 4);
        assert_eq!(out.warnings[0].field, "hardware_concurrency");
        assert_eq!(out.warnings[0].requested, "999");
        assert_eq!(out.warnings[0].clamped_to, "18");

        assert_eq!(out.warnings[1].field, "device_memory");
        assert_eq!(out.warnings[1].requested, "8");
        assert_eq!(out.warnings[1].clamped_to, "4");

        assert_eq!(out.warnings[2].field, "screen_width");
        assert_eq!(out.warnings[2].requested, "800");
        assert_eq!(out.warnings[2].clamped_to, "1280");

        assert_eq!(out.warnings[3].field, "screen_height");
        assert_eq!(out.warnings[3].requested, "600");
        assert_eq!(out.warnings[3].clamped_to, "800");
    }

    #[test]
    fn builtin_16g_32g_presets_emit_zero_device_memory_warning_on_8gb_plus_host() {
        for mem_gb in [8, 16, 18, 32] {
            let fp = make_fingerprint(TargetOs::Windows, Some(12), mem_gb, Some((1920, 1080)));
            let mut input = base_input(&fp, ChromiumDialect::Apostate);
            input.host_limits = HostHardwareLimits {
                logical_cores: 18,
                total_memory_gb: 24,
            };
            let out = build_chromium_launch_flags(input);
            assert!(
                out.args
                    .contains(&"--fingerprint-device-memory=8".to_string()),
                "expected W3C 8 GiB cap for {mem_gb} GiB preset"
            );
            assert!(
                out.warnings.is_empty(),
                "expected zero warnings for {mem_gb} GiB preset on 24 GiB host, got: {:?}",
                out.warnings
            );
        }
    }

    #[test]
    fn low_memory_host_and_non_bucket_under_8g_still_emit_device_memory_warning() {
        // 6 GiB host clamping a 16 GiB preset (effective Chromium 8 GiB -> 4 GiB)
        let fp = make_fingerprint(TargetOs::Windows, Some(8), 16, Some((1920, 1080)));
        let mut low_host = base_input(&fp, ChromiumDialect::Apostate);
        low_host.host_limits = HostHardwareLimits {
            logical_cores: 8,
            total_memory_gb: 6,
        };
        let out = build_chromium_launch_flags(low_host);
        assert!(out
            .args
            .contains(&"--fingerprint-device-memory=4".to_string()));
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(out.warnings[0].field, "device_memory");
        assert_eq!(out.warnings[0].requested, "8");
        assert_eq!(out.warnings[0].clamped_to, "4");

        // Custom 6 GiB preset on 16 GiB host snaps 6 -> 4 and warns
        let fp6 = make_fingerprint(TargetOs::Windows, Some(8), 6, Some((1920, 1080)));
        let out6 = build_chromium_launch_flags(base_input(&fp6, ChromiumDialect::Apostate));
        assert!(out6
            .args
            .contains(&"--fingerprint-device-memory=4".to_string()));
        assert_eq!(out6.warnings.len(), 1);
        assert_eq!(out6.warnings[0].requested, "6");
        assert_eq!(out6.warnings[0].clamped_to, "4");
    }

    #[test]
    fn aliasmode_emits_force_device_scale_factor_on_hidpi_and_honors_override() {
        let mut fp = make_fingerprint(TargetOs::Windows, Some(8), 16, Some((1920, 1080)));

        // Windows 4K 200% -> --force-device-scale-factor=2
        let mut hi = base_input(&fp, ChromiumDialect::Apostate);
        hi.source_repo = Some("aliasmode/aliasmode-chromium");
        hi.host_scale_factor = Some(2.0);
        let out2 = build_chromium_launch_flags(hi);
        assert!(out2
            .args
            .contains(&"--force-device-scale-factor=2".to_string()));

        // Windows 125% -> --force-device-scale-factor=1.25
        let mut hi125 = base_input(&fp, ChromiumDialect::Apostate);
        hi125.source_repo = Some("aliasmode/aliasmode-chromium");
        hi125.host_scale_factor = Some(1.2500001);
        let out125 = build_chromium_launch_flags(hi125);
        assert!(out125
            .args
            .contains(&"--force-device-scale-factor=1.25".to_string()));

        // Standard 100% display -> omitted
        let mut s1 = base_input(&fp, ChromiumDialect::Apostate);
        s1.source_repo = Some("aliasmode/aliasmode-chromium");
        s1.host_scale_factor = Some(1.0);
        let out1 = build_chromium_launch_flags(s1);
        assert!(!out1
            .args
            .iter()
            .any(|a| a.starts_with("--force-device-scale-factor=")));

        // Non-AliasMode repo (heretic-tech/apostate) -> omitted even on 200% HiDPI
        let mut ap = base_input(&fp, ChromiumDialect::Apostate);
        ap.source_repo = Some("heretic-tech/apostate");
        ap.host_scale_factor = Some(2.0);
        let out_ap = build_chromium_launch_flags(ap);
        assert!(!out_ap
            .args
            .iter()
            .any(|a| a.starts_with("--force-device-scale-factor=")));

        // macOS persona on 150% Windows HiDPI -> snaps to authentic Retina 2x
        let fp_mac = make_fingerprint(TargetOs::Macos, Some(8), 16, Some((1512, 982)));
        let mut mac_in = base_input(&fp_mac, ChromiumDialect::Apostate);
        mac_in.source_repo = Some("aliasmode/aliasmode-chromium");
        mac_in.host_scale_factor = Some(1.5);
        let out_mac = build_chromium_launch_flags(mac_in);
        assert!(out_mac
            .args
            .contains(&"--force-device-scale-factor=2".to_string()));

        // Explicit custom_overrides["window.devicePixelRatio"] takes precedence
        fp.custom_overrides = json!({"window.devicePixelRatio": 1.5});
        let mut ov = base_input(&fp, ChromiumDialect::Apostate);
        ov.source_repo = Some("aliasmode/aliasmode-chromium");
        ov.host_scale_factor = Some(2.0);
        let out_ov = build_chromium_launch_flags(ov);
        assert!(out_ov
            .args
            .contains(&"--force-device-scale-factor=1.5".to_string()));
    }

    #[test]
    fn device_memory_snaps_to_standard_chromium_buckets() {
        assert_eq!(clamp_device_memory_gb(16, 24), 8);
        assert_eq!(clamp_device_memory_gb(16, 6), 4);
        assert_eq!(clamp_device_memory_gb(6, 16), 4);
        assert_eq!(clamp_device_memory_gb(3, 16), 2);
        assert_eq!(clamp_device_memory_gb(2, 2), 2);
        assert_eq!(clamp_device_memory_gb(1, 1), 1);
        assert_eq!(clamp_device_memory_gb(8, 0), 1);
        assert_eq!(clamp_device_memory_gb(0, 8), 1);
    }

    #[test]
    fn zero_host_limits_and_missing_hardware_use_safe_floors_and_defaults() {
        let fp = make_fingerprint(TargetOs::Linux, None, 0, None);
        let mut input = base_input(&fp, ChromiumDialect::Apostate);
        input.host_limits = HostHardwareLimits {
            logical_cores: 0,
            total_memory_gb: 0,
        };

        let out = build_chromium_launch_flags(input);
        assert!(out
            .args
            .contains(&"--fingerprint-hardware-concurrency=1".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-device-memory=1".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-screen-width=1920".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-screen-height=1080".to_string()));
        assert_eq!(out.warnings.len(), 2);
    }

    #[test]
    fn no_warnings_when_hardware_fits_host_and_bucket() {
        let fp = make_fingerprint(TargetOs::Windows, Some(8), 8, Some((1920, 1080)));
        let out = build_chromium_launch_flags(base_input(&fp, ChromiumDialect::Apostate));
        assert!(out.warnings.is_empty(), "warnings: {:?}", out.warnings);
        assert!(out
            .args
            .contains(&"--fingerprint=onigiri-0123456789abcdef".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-platform=windows".to_string()));
    }

    #[test]
    fn apostate_noise_flag_is_strictly_presence_only() {
        let fp = make_fingerprint(TargetOs::Windows, Some(8), 8, Some((1920, 1080)));

        let mut off_input = base_input(&fp, ChromiumDialect::Apostate);
        off_input.enable_noise = false;
        let off = build_chromium_launch_flags(off_input);
        assert!(
            !off.args.iter().any(|a| a.contains("fingerprint-noise")),
            "disable must emit zero noise flag (never =false): {:?}",
            off.args
        );

        let mut on_input = base_input(&fp, ChromiumDialect::Apostate);
        on_input.enable_noise = true;
        let on = build_chromium_launch_flags(on_input);
        assert!(on.args.contains(&"--fingerprint-noise".to_string()));
        assert!(!on
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-noise=")));
    }

    #[test]
    fn apostate_emits_fingerprint_locale_and_never_lang() {
        let fp = make_fingerprint(TargetOs::Windows, Some(8), 8, Some((1920, 1080)));
        let geo = ProxyGeoInput {
            exit_ip: Some("203.0.113.42".to_string()),
            country: Some("DE".to_string()),
            city: Some("Frankfurt".to_string()),
            timezone: Some("Europe/Berlin".to_string()),
            latitude: Some(50.1109),
            longitude: Some(8.6821),
        };
        let resolved = ProxyAlignedNetwork::resolve(&NetworkPolicy::default(), Some(&geo));

        let mut input = base_input(&fp, ChromiumDialect::Apostate);
        input.resolved_network = Some(&resolved);
        let out = build_chromium_launch_flags(input);

        assert!(out.args.contains(&"--fingerprint-locale=de-DE".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-timezone=Europe/Berlin".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-webrtc-ip=203.0.113.42".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-webrtc-udp=block".to_string()));
        assert!(!out
            .args
            .iter()
            .any(|a| a == "--lang" || a.starts_with("--lang=")));
        // Non-AliasMode repo must NOT emit AliasMode-only flags
        assert!(!out.args.contains(&"--fingerprint-gpu-host".to_string()));
        assert!(!out
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-geolocation=")));

        // Direct full BCP-47 locale_language tag also works verbatim
        let direct = ResolvedNetworkAlignment {
            locale_language: Some("fr-FR".to_string()),
            ..Default::default()
        };
        let mut direct_input = base_input(&fp, ChromiumDialect::Apostate);
        direct_input.resolved_network = Some(&direct);
        let direct_out = build_chromium_launch_flags(direct_input);
        assert!(direct_out
            .args
            .contains(&"--fingerprint-locale=fr-FR".to_string()));
        assert!(!direct_out.args.iter().any(|a| a.starts_with("--lang")));
    }

    #[test]
    fn aliasmode_emits_gpu_host_same_os_and_geolocation() {
        let fp = make_fingerprint(TargetOs::Windows, Some(8), 8, Some((1920, 1080)));
        let resolved = ResolvedNetworkAlignment {
            latitude: Some(37.7749),
            longitude: Some(-122.4194),
            accuracy: Some(25.0),
            timezone: Some("America/Los_Angeles".to_string()),
            locale_language: Some("en".to_string()),
            locale_region: Some("US".to_string()),
            ..Default::default()
        };

        // Same OS -> emits --fingerprint-gpu-host + --fingerprint-geolocation
        let mut same_os = base_input(&fp, ChromiumDialect::Apostate);
        same_os.source_repo = Some("aliasmode/aliasmode-chromium");
        same_os.host_os = Some(TargetOs::Windows);
        same_os.resolved_network = Some(&resolved);
        let out = build_chromium_launch_flags(same_os);
        assert!(out.args.contains(&"--fingerprint-gpu-host".to_string()));
        assert!(out
            .args
            .contains(&"--fingerprint-geolocation=37.7749,-122.4194,25".to_string()));

        // Cross OS -> omits --fingerprint-gpu-host, still emits geolocation
        let mut cross_os = base_input(&fp, ChromiumDialect::Apostate);
        cross_os.source_repo = Some("aliasmode/aliasmode-chromium");
        cross_os.host_os = Some(TargetOs::Linux);
        cross_os.resolved_network = Some(&resolved);
        let cross_out = build_chromium_launch_flags(cross_os);
        assert!(!cross_out
            .args
            .contains(&"--fingerprint-gpu-host".to_string()));
        assert!(cross_out
            .args
            .contains(&"--fingerprint-geolocation=37.7749,-122.4194,25".to_string()));

        // Unknown host_os -> omits --fingerprint-gpu-host
        let mut unknown_os = base_input(&fp, ChromiumDialect::Apostate);
        unknown_os.source_repo = Some("aliasmode/aliasmode-chromium");
        unknown_os.host_os = None;
        let unknown_out = build_chromium_launch_flags(unknown_os);
        assert!(!unknown_out
            .args
            .contains(&"--fingerprint-gpu-host".to_string()));
    }

    #[test]
    fn apostate_gpu_override_enforces_os_coherence_and_skips_preset_strings() {
        // Built-in Camoufox preset GPU strings must NOT be emitted to Apostate (avoid exit 1).
        let preset_hw = PresetCatalog::global().default_for_os(TargetOs::Windows);
        let mut fp = make_fingerprint(TargetOs::Windows, Some(8), 8, Some((1920, 1080)));
        fp.hardware = preset_hw;
        let preset_out = build_chromium_launch_flags(base_input(&fp, ChromiumDialect::Apostate));
        assert!(!preset_out
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-gpu-vendor=")
                || a.starts_with("--fingerprint-gpu-renderer=")));

        // Coherent explicit override in custom_overrides IS emitted (and suppresses --fingerprint-gpu-host).
        fp.custom_overrides = json!({
            "webGl:vendor": "Google Inc. (NVIDIA)",
            "webGl:renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002503) Direct3D11 vs_5_0 ps_5_0, D3D11)"
        });
        let mut override_in = base_input(&fp, ChromiumDialect::Apostate);
        override_in.source_repo = Some("aliasmode/aliasmode-chromium");
        override_in.host_os = Some(TargetOs::Windows);
        let override_out = build_chromium_launch_flags(override_in);
        assert!(!override_out
            .args
            .contains(&"--fingerprint-gpu-host".to_string()));
        assert!(override_out
            .args
            .contains(&"--fingerprint-gpu-vendor=Google Inc. (NVIDIA)".to_string()));
        assert!(override_out.args.contains(
            &"--fingerprint-gpu-renderer=ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002503) Direct3D11 vs_5_0 ps_5_0, D3D11)".to_string()
        ));

        // Cross-OS / family-mismatched override (Apple Metal on Windows) is omitted + warns.
        fp.custom_overrides = json!({
            "webGl:vendor": "Google Inc. (Apple)",
            "webGl:renderer": "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)"
        });
        let mismatch_out = build_chromium_launch_flags(base_input(&fp, ChromiumDialect::Apostate));
        assert!(!mismatch_out
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-gpu-vendor=")));
        assert!(mismatch_out.warnings.iter().any(|w| w.field == "gpu"));

        // Vendor/renderer family contradiction (NVIDIA vendor + Intel renderer) is omitted + warns.
        fp.custom_overrides = json!({
            "webGl:vendor": "Google Inc. (NVIDIA)",
            "webGl:renderer": "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00009BC8) Direct3D11 vs_5_0 ps_5_0, D3D11)"
        });
        let contra_out = build_chromium_launch_flags(base_input(&fp, ChromiumDialect::Apostate));
        assert!(!contra_out
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-gpu-vendor=")));
        assert!(contra_out.warnings.iter().any(|w| w.field == "gpu"));
    }

    #[test]
    fn fingerprint_chromium_dialect_flags_and_noise_toggle() {
        let fp = make_fingerprint(TargetOs::Macos, Some(24), 16, Some((1440, 900)));
        let resolved = ResolvedNetworkAlignment {
            locale_language: Some("ja".to_string()),
            locale_region: Some("JP".to_string()),
            timezone: Some("Asia/Tokyo".to_string()),
            ..Default::default()
        };
        let expected_seed = positive_i32_seed(sample_uuid());
        assert!(expected_seed > 0);
        assert_eq!(positive_i32_seed(Uuid::nil()), 1);

        let mut off_in = base_input(&fp, ChromiumDialect::FingerprintChromium);
        off_in.host_limits = HostHardwareLimits {
            logical_cores: 8,
            total_memory_gb: 16,
        };
        off_in.resolved_network = Some(&resolved);
        off_in.enable_noise = false;

        let off = build_chromium_launch_flags(off_in);
        assert!(off.args.contains(&format!("--fingerprint={expected_seed}")));
        assert!(off
            .args
            .contains(&"--fingerprint-platform=macos".to_string()));
        assert!(off.args.contains(&"--fingerprint-brand=Chrome".to_string()));
        assert!(off
            .args
            .contains(&"--fingerprint-hardware-concurrency=8".to_string()));
        assert!(off.args.contains(&"--lang=ja-JP".to_string()));
        assert!(off.args.contains(&"--timezone=Asia/Tokyo".to_string()));
        assert!(off.args.contains(&"--disable-non-proxied-udp".to_string()));
        assert!(off
            .args
            .contains(&"--disable-spoofing=canvas,audio,font,clientrects".to_string()));
        assert_eq!(off.warnings.len(), 1);
        assert_eq!(off.warnings[0].field, "hardware_concurrency");

        let mut on_in = base_input(&fp, ChromiumDialect::FingerprintChromium);
        on_in.enable_noise = true;
        let on = build_chromium_launch_flags(on_in);
        assert!(!on.args.iter().any(|a| a.starts_with("--disable-spoofing=")));
    }

    #[test]
    fn ovobrowser_dialect_flags_and_noise_toggle() {
        let fp = make_fingerprint(TargetOs::Linux, Some(8), 8, Some((1920, 1080)));
        let resolved = ResolvedNetworkAlignment {
            locale_language: Some("en-GB".to_string()),
            timezone: Some("Europe/London".to_string()),
            ..Default::default()
        };
        let seed = positive_i32_seed(sample_uuid());

        let mut on_in = base_input(&fp, ChromiumDialect::Ovobrowser);
        on_in.resolved_network = Some(&resolved);
        on_in.enable_noise = true;
        let on = build_chromium_launch_flags(on_in);
        assert!(on.args.contains(&format!("--fingerprint={seed}")));
        assert!(on
            .args
            .contains(&"--fingerprint-platform=linux".to_string()));
        assert!(on.args.contains(&"--lang=en-GB".to_string()));
        assert!(on.args.contains(&"--timezone=Europe/London".to_string()));
        assert!(on.args.contains(&format!("--fingerprint-canvas={seed}")));
        assert!(on.args.contains(&format!("--fingerprint-webgl={seed}")));
        assert!(on.args.contains(&format!("--fingerprint-audio={seed}")));
        assert!(on.args.contains(&format!("--fingerprint-rects={seed}")));
        assert!(on.args.contains(&format!("--fingerprint-font={seed}")));

        let mut off_in = base_input(&fp, ChromiumDialect::Ovobrowser);
        off_in.enable_noise = false;
        let off = build_chromium_launch_flags(off_in);
        assert!(!off
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-canvas=")));
        assert!(!off
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-font=")));
    }

    #[test]
    fn vanilla_dialect_emits_zero_spoofing_flags() {
        let fp = make_fingerprint(TargetOs::Windows, Some(32), 64, Some((800, 600)));
        let mut input = base_input(&fp, ChromiumDialect::Vanilla);
        input.enable_noise = true;
        input.bridge_port = None;
        let out = build_chromium_launch_flags(input);
        assert!(out.args.is_empty(), "expected zero args: {:?}", out.args);
        assert!(out.warnings.is_empty());
    }

    #[test]
    fn unified_socks5_leak_defense_applies_to_all_dialects_without_quotes() {
        let fp = make_fingerprint(TargetOs::Windows, Some(8), 8, Some((1920, 1080)));
        for dialect in [
            ChromiumDialect::Apostate,
            ChromiumDialect::FingerprintChromium,
            ChromiumDialect::Ovobrowser,
            ChromiumDialect::Vanilla,
        ] {
            let mut input = base_input(&fp, dialect);
            input.bridge_port = Some(43210);
            let out = build_chromium_launch_flags(input);
            assert!(out
                .args
                .contains(&"--proxy-server=socks5://127.0.0.1:43210".to_string()));
            let resolver = out
                .args
                .iter()
                .find(|a| a.starts_with("--host-resolver-rules="))
                .expect("host-resolver-rules present");
            assert_eq!(
                resolver,
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
            );
            assert!(!resolver.contains('"'));
            assert!(out.args.contains(&"--disable-quic".to_string()));
            assert!(out.args.contains(
                &"--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()
            ));
        }
    }

    #[test]
    fn never_emits_remote_allow_origins_or_remote_debugging_port() {
        let mut fp = make_fingerprint(TargetOs::Windows, Some(8), 8, Some((1920, 1080)));
        fp.custom_overrides = json!({
            "webGl:vendor": "Google Inc. (NVIDIA) --remote-allow-origins=*",
            "webGl:renderer": "ANGLE --remote-debugging-port=9222"
        });
        let adversarial_net = ResolvedNetworkAlignment {
            locale_language: Some("en-US --remote-allow-origins=*".to_string()),
            timezone: Some("Etc/UTC --remote-debugging-port=0".to_string()),
            ..Default::default()
        };

        for dialect in [
            ChromiumDialect::Apostate,
            ChromiumDialect::FingerprintChromium,
            ChromiumDialect::Ovobrowser,
            ChromiumDialect::Vanilla,
        ] {
            let mut input = base_input(&fp, dialect);
            input.resolved_network = Some(&adversarial_net);
            input.bridge_port = Some(10808);
            input.enable_noise = true;
            let out = build_chromium_launch_flags(input);
            assert!(!out
                .args
                .iter()
                .any(|a| a.to_ascii_lowercase().contains("--remote-allow-origins")));
            assert!(!out
                .args
                .iter()
                .any(|a| a.to_ascii_lowercase().contains("--remote-debugging-port")));
        }
    }

    #[test]
    fn build_chromium_user_agent_matches_all_three_oses() {
        assert_eq!(
            build_chromium_user_agent(TargetOs::Windows, 155),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        );
        assert_eq!(
            build_chromium_user_agent(TargetOs::Macos, 155),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        );
        assert_eq!(
            build_chromium_user_agent(TargetOs::Linux, 155),
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        );
    }

    #[test]
    fn sync_pinned_hardware_chromium_ua_updates_and_is_idempotent() {
        let mut hw = PresetCatalog::global().default_for_os(TargetOs::Windows);
        let original_firefox_ua = hw.properties["navigator.userAgent"].clone();

        // Major 0 is a strict no-op.
        assert!(!sync_pinned_hardware_chromium_ua(&mut hw, 0));
        assert_eq!(hw.properties["navigator.userAgent"], original_firefox_ua);

        // Sync to Chrome 155 updates userAgent, appVersion, and existing headers.User-Agent.
        assert!(sync_pinned_hardware_chromium_ua(&mut hw, 155));
        let expected_ua = build_chromium_user_agent(TargetOs::Windows, 155);
        assert_eq!(
            hw.properties["navigator.userAgent"].as_str(),
            Some(expected_ua.as_str())
        );
        assert_eq!(
            hw.properties["headers.User-Agent"].as_str(),
            Some(expected_ua.as_str())
        );
        assert_eq!(
            hw.properties["navigator.appVersion"].as_str(),
            Some(
                "5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
            )
        );

        // Re-running with the same major is a no-op.
        assert!(!sync_pinned_hardware_chromium_ua(&mut hw, 155));

        // Upgrading to Chrome 156 updates cleanly.
        assert!(sync_pinned_hardware_chromium_ua(&mut hw, 156));
        assert_eq!(
            hw.properties["navigator.userAgent"].as_str(),
            Some(build_chromium_user_agent(TargetOs::Windows, 156).as_str())
        );

        // Global preset catalog stays untouched (Firefox UA intact).
        let fresh_ff = PresetCatalog::global().default_for_os(TargetOs::Windows);
        assert!(fresh_ff.properties["navigator.userAgent"]
            .as_str()
            .is_some_and(|s| s.contains("Firefox/")));
    }

    #[test]
    fn has_custom_addon_override_detects_non_empty_addons() {
        assert!(!has_custom_addon_override(&json!(null)));
        assert!(!has_custom_addon_override(&json!([])));
        assert!(!has_custom_addon_override(&json!({})));
        assert!(!has_custom_addon_override(&json!({"timezone": "Etc/UTC"})));
        assert!(!has_custom_addon_override(&json!({"addons": null})));
        assert!(!has_custom_addon_override(&json!({"addons": []})));
        assert!(!has_custom_addon_override(&json!({"addons": ["", "   "]})));
        assert!(!has_custom_addon_override(&json!({"addons": "  "})));
        assert!(!has_custom_addon_override(&json!({"addons": {}})));

        assert!(has_custom_addon_override(
            &json!({"addons": ["/path/to/ext"]})
        ));
        assert!(has_custom_addon_override(
            &json!({"addons": ["", "/path/to/ext"]})
        ));
        assert!(has_custom_addon_override(
            &json!({"addons": "/path/to/ext"})
        ));
        assert!(has_custom_addon_override(&json!({"addons": [123]})));
        assert!(has_custom_addon_override(&json!({"addons": {"a": 1}})));
    }

    #[test]
    fn extra_coherence_geo_webrtc_and_seed_edge_cases() {
        // macOS and Linux GPU coherence checks
        assert!(is_gpu_coherent_for_target_os(
            TargetOs::Macos,
            "Google Inc. (Apple)",
            "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)"
        ));
        assert!(!is_gpu_coherent_for_target_os(
            TargetOs::Macos,
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, Direct3D11 vs_5_0 ps_5_0, D3D11)"
        ));
        assert!(is_gpu_coherent_for_target_os(
            TargetOs::Linux,
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, Vulkan 1.4.312 (NVIDIA NVIDIA GeForce RTX 4060 (0x00002882)), NVIDIA)"
        ));
        assert!(is_gpu_coherent_for_target_os(
            TargetOs::Linux,
            "Google Inc. (Google)",
            "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"
        ));
        assert!(!is_gpu_coherent_for_target_os(
            TargetOs::Linux,
            "Google Inc. (Intel)",
            "ANGLE (Intel, Direct3D11 vs_5_0 ps_5_0, D3D11)"
        ));

        // Incomplete GPU override suppresses --fingerprint-gpu-host and warns
        let mut fp = make_fingerprint(TargetOs::Windows, Some(8), 8, Some((1920, 1080)));
        fp.custom_overrides = json!({"webGl:vendor": "Google Inc. (NVIDIA)"});
        let mut inc_in = base_input(&fp, ChromiumDialect::Apostate);
        inc_in.source_repo = Some("aliasmode/aliasmode-chromium");
        let inc_out = build_chromium_launch_flags(inc_in);
        assert!(!inc_out.args.contains(&"--fingerprint-gpu-host".to_string()));
        assert!(inc_out.warnings.iter().any(|w| w.field == "gpu"));

        // Invalid geolocation & non-IPv4 webrtc are omitted; missing accuracy defaults to 50
        fp.custom_overrides = json!({});
        let bad_net = ResolvedNetworkAlignment {
            latitude: Some(91.0),
            longitude: Some(0.0),
            webrtc_ipv4: Some("2001:db8::1".to_string()),
            ..Default::default()
        };
        let mut bad_in = base_input(&fp, ChromiumDialect::Apostate);
        bad_in.source_repo = Some("aliasmode/aliasmode-chromium");
        bad_in.resolved_network = Some(&bad_net);
        let bad_out = build_chromium_launch_flags(bad_in);
        assert!(!bad_out
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-geolocation=")));
        assert!(!bad_out
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-webrtc-ip=")));

        let default_acc_net = ResolvedNetworkAlignment {
            latitude: Some(-0.0),
            longitude: Some(10.5),
            accuracy: None,
            ..Default::default()
        };
        let mut acc_in = base_input(&fp, ChromiumDialect::Apostate);
        acc_in.source_repo = Some("aliasmode/aliasmode-chromium");
        acc_in.resolved_network = Some(&default_acc_net);
        let acc_out = build_chromium_launch_flags(acc_in);
        assert!(acc_out
            .args
            .contains(&"--fingerprint-geolocation=0,10.5,50".to_string()));

        // UUIDs sharing first 4 bytes still produce distinct positive i32 seeds
        let u1 = Uuid::parse_str("01900000-0000-7000-8000-000000000001").expect("uuid1");
        let u2 = Uuid::parse_str("01900000-0000-7000-8000-000000000002").expect("uuid2");
        assert_ne!(positive_i32_seed(u1), positive_i32_seed(u2));
        assert!(positive_i32_seed(u1) > 0);
        assert!(positive_i32_seed(u2) > 0);
    }

    #[test]
    fn sanitizes_locale_timezone_and_blocks_remote_debugging_pipe() {
        let fp = make_fingerprint(TargetOs::Linux, Some(8), 8, Some((1920, 1080)));
        let hostile_net = ResolvedNetworkAlignment {
            locale_language: Some("en-US --remote-allow-origins=*".into()),
            timezone: Some("America/New_York;id".into()),
            ..Default::default()
        };
        let mut inp = base_input(&fp, ChromiumDialect::Apostate);
        inp.resolved_network = Some(&hostile_net);
        let out = build_chromium_launch_flags(inp);
        assert!(!out
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-locale=")));
        assert!(!out
            .args
            .iter()
            .any(|a| a.starts_with("--fingerprint-timezone=")));

        for forbidden in [
            "--remote-debugging-pipe",
            "-remote-debugging-pipe",
            "-remote-allow-origins=*",
            "--remote-debugging-address=0.0.0.0",
        ] {
            assert!(
                is_forbidden_chromium_arg(forbidden),
                "must classify {forbidden} as forbidden"
            );
        }
    }
}
