//! Fingerprint real-device presets, dynamic Camoufox `properties.json` schema filtering,
//! runtime `CAMOU_CONFIG` assembly, and preflight coherence validation (`F024–F026`, `F031`).

pub mod assembler;
pub mod chromium_flags;
pub mod coherence;
pub mod presets;
pub mod schema;

pub use assembler::{
    country_default_locale, sync_pinned_hardware_ua, sync_ua_firefox_version, AssembleRequest,
    AssembledFingerprint, CountryLocaleDefault, FingerprintAssembler, ProxyAlignedNetwork,
    ProxyGeoInput, ResolvedNetworkAlignment, HARDWARE_WINDOW_GEOMETRY_KEYS,
    WINDOW_SIZE_OVERRIDE_KEYS,
};
pub use chromium_flags::{
    build_chromium_launch_flags, build_chromium_user_agent, has_custom_addon_override,
    sync_pinned_hardware_chromium_ua, ChromiumFlagInput, ChromiumLaunchFlags, ClampingWarning,
};
pub use coherence::{
    CoherenceChecker, PreflightInput, PreflightIssue, PreflightProxyState, PreflightResult,
};
pub use presets::{DevicePresetSummary, PresetCatalog};
pub use schema::{
    FilteredKeyDiagnostic, FilteredKeyReason, PropertiesSchema, PropertyType, SchemaSource,
    EMBEDDED_PROPERTIES_V159_JSON, EMBEDDED_SCHEMA_VERSION,
};
