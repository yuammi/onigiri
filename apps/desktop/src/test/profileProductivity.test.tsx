import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ToastViewport, TooltipProvider } from "@/components/ui";
import { BulkEditDialog } from "@/features/profiles/BulkEditDialog";
import { ProfileDrawer } from "@/features/profiles/ProfileDrawer";
import { ProfilesView } from "@/features/profiles/ProfilesView";
import {
  computeProxyDistribution,
  ProxyDistributionDialog,
} from "@/features/profiles/ProxyDistributionDialog";
import {
  MAX_BULK_PROFILES,
  QuickCreateProfileModal,
} from "@/features/profiles/QuickCreateProfileModal";
import {
  formatProxiesForExport,
  ProxyExportDialog,
} from "@/features/proxies/ProxyExportDialog";
import { AgentsSettingsSection } from "@/features/settings/AgentsSettingsSection";
import { changeAppLanguage } from "@/i18n";
import {
  api,
  type AppBootstrap,
  type DevicePresetSummary,
  type ExtensionRecord,
  type GeneralSettings,
  type GroupWithCount,
  type KernelRecord,
  type ProfileDetailResponse,
  type ProfileListItem,
  type ProxyNode,
  type TagWithCount,
} from "@/lib/api";
import {
  buildCdpConnectSnippet,
  buildLocalApiSnippet,
  maskApiToken,
  ONIGIRI_API_EXAMPLES,
  type LocalApiSpec,
} from "@/lib/apiSnippets";
import { CfmAppError } from "@/lib/errors";
import {
  matchesProfileQuery,
  parseProfileQuery,
  PROFILE_SEARCH_EXAMPLES,
  PROFILE_SEARCH_FIELDS,
  type ProfileQueryContext,
} from "@/lib/profileSearch";
import { queryKeys } from "@/lib/queryKeys";
import {
  invertIdSelection,
  loadProfileTablePrefs,
  pinnedFirst,
  selectIdRange,
  TABLE_PREFS_STORAGE_KEY,
  TABLE_VIEW_LIMIT,
  TEMPLATE_LIMIT,
  togglePinnedIds,
  upsertProfileTemplate,
  upsertSavedView,
  type ProfileTemplate,
  type SavedProfileView,
} from "@/lib/tablePrefs";
import { useUiStore } from "@/stores/uiStore";

vi.mock("@/lib/platform", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/platform")>();
  return {
    ...actual,
    isTauriInvokeAvailable: vi.fn(() => false),
    hasTauriWindowMetadata: vi.fn(() => false),
    writeClipboardText: vi.fn(async () => true),
  };
});

import { writeClipboardText } from "@/lib/platform";

const mockedWriteClipboard = vi.mocked(writeClipboardText);

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "../../../..");
const NOW_MS = Date.UTC(2026, 5, 20, 12, 0, 0);
const DAY_MS = 86_400_000;

const BASE_KERNEL: KernelRecord = {
  version: "v159.0-beta.43",
  firefox_major: 159,
  dir_rel_path: "kernels/camoufox-v159.0-beta.43",
  sha256: "abcdef0123456789",
  source: "github",
  ubo_rel_path: "addons/UBO",
  is_active: true,
  installed_at: 1_730_000_000,
};

function makeSettings(overrides?: Partial<GeneralSettings>): GeneralSettings {
  return {
    language: "en-US",
    theme: "light",
    strict_proxy_mode: false,
    idle_lock_minutes: null,
    kernel_mirror_url: null,
    kernel_download_proxy_id: null,
    trash_retention_days: 30,
    geoip_mmdb_rel_path: null,
    browser_window_mode: "quarter_screen",
    browser_window_width: 960,
    browser_window_height: 540,
    remember_window_geometry: true,
    local_api_enabled: true,
    local_api_port: 47321,
    ...overrides,
  };
}

function makeBootstrap(overrides?: Partial<AppBootstrap>): AppBootstrap {
  return {
    brand: {
      app_name: "Onigiri",
      app_id: "app.onigiri.browser",
      product_slug: "onigiri",
      binary_name: "onigiri",
      data_dir_name: "Onigiri",
      archive_ext: "onp",
      protocol_scheme: "onigiri",
      upstream_kernel_repo: "daijro/camoucat",
      license: "Onigiri Community License 1.0",
      repository_url: "https://github.com/yuammi/onigiri",
    },
    runtime_mode: "installed",
    data_root: "/tmp/onigiri-test",
    vault_status: {
      mode: "seamless",
      unlocked: true,
      key_storage: "os_keyring",
      portable_unprotected: false,
      idle_lock_minutes: null,
    },
    active_kernel: BASE_KERNEL,
    settings: makeSettings(),
    geoip_status: {
      available: false,
      rel_path: null,
      file_size_bytes: null,
      database_type: null,
      build_epoch: null,
      ip_version: null,
    },
    counts: {
      profiles: 4,
      running_profiles: 1,
      trash_profiles: 0,
      groups: 3,
      tags: 4,
      proxies: 3,
      extensions: 2,
      kernels: 1,
    },
    capabilities: {
      max_local_profiles: null,
      supports_cloud_sync: false,
      supports_team_workspace: false,
      telemetry_enabled: false,
    },
    ...overrides,
  };
}

function makeProxy(overrides: Partial<ProxyNode> & { id: string }): ProxyNode {
  return {
    name: `Proxy ${overrides.id}`,
    protocol: "socks5",
    host: "198.51.100.10",
    port: 1080,
    username: null,
    has_password: false,
    last_exit_ip: "198.51.100.10",
    last_country: "US",
    last_city: "New York",
    last_timezone: "America/New_York",
    last_latitude: 40.71,
    last_longitude: -74.0,
    last_latency_ms: 42,
    health_status: "ok",
    last_checked_at: 1_765_000_000,
    revision: 1,
    created_at: 1_765_000_000,
    updated_at: 1_765_000_000,
    deleted_at: null,
    ...overrides,
  };
}

function makeProfile(
  overrides: Partial<ProfileListItem> & { id: string; name: string }
): ProfileListItem {
  return {
    group_id: null,
    proxy_id: null,
    kernel_version: null,
    startup_urls: [],
    notes: "",
    status_badge: null,
    color: null,
    ubo_enabled: true,
    launch_count: 1,
    last_used_at: Math.floor((NOW_MS - 2 * DAY_MS) / 1000),
    revision: 1,
    created_at: Math.floor(Date.UTC(2026, 5, 10) / 1000),
    updated_at: Math.floor(Date.UTC(2026, 5, 18) / 1000),
    deleted_at: null,
    runtime_status: "idle",
    preset_id: "win11-rtx3060-1080p",
    target_os: "windows",
    device_label: "Windows 11 · Desktop",
    gpu_summary: "RTX 3060",
    primary_email: null,
    has_totp: false,
    tag_ids: [],
    engine_kind: "camoufox",
    ...overrides,
  };
}

function makeGroup(id: string, name: string, count = 1): GroupWithCount {
  return {
    group: {
      id,
      name,
      color: "#2563EB",
      sort_order: 0,
      revision: 1,
      created_at: 1_765_000_000,
      updated_at: 1_765_000_000,
      deleted_at: null,
    },
    profile_count: count,
  };
}

function makeTag(id: string, name: string, count = 1): TagWithCount {
  return {
    tag: {
      id,
      name,
      color: null,
      revision: 1,
      created_at: 1_765_000_000,
      updated_at: 1_765_000_000,
      deleted_at: null,
    },
    profile_count: count,
  };
}

function makeTemplateInput(
  overrides?: Partial<Omit<ProfileTemplate, "id" | "createdAt">>
): Omit<ProfileTemplate, "id" | "createdAt"> {
  return {
    name: "Default Template",
    engineType: "chromium",
    kernelVersion: null,
    targetOs: "windows",
    presetId: "win11-rtx3060-1080p",
    groupId: "grp-a",
    tagIds: ["tag-ads"],
    proxyId: "px-us",
    notes: "Template notes",
    startupUrls: ["https://example.com"],
    uboEnabled: false,
    cdpEnabled: true,
    autoProxyAlign: false,
    strictProxy: true,
    webrtcIpv4Only: false,
    extensionIds: ["ext-cr-1"],
    customOverrides: { "navigator.hardwareConcurrency": 12 },
    ...overrides,
  };
}

function makeChromiumDetail(
  overrides?: Partial<ProfileDetailResponse> & {
    profileOverrides?: Partial<ProfileDetailResponse["profile"]>;
  }
): ProfileDetailResponse {
  const { profileOverrides, ...rest } = overrides ?? {};
  return {
    profile: {
      id: "prof-cr-detail",
      name: "Chromium Ops",
      engine_kind: "chromium",
      cdp_enabled: true,
      group_id: "grp-a",
      proxy_id: "px-us",
      kernel_version: null,
      startup_urls: ["https://shop.example.com", "https://admin.example.com"],
      notes: "VIP checkout template",
      status_badge: null,
      color: "#2563EB",
      ubo_enabled: false,
      launch_count: 5,
      last_used_at: 1_765_000_500,
      revision: 2,
      created_at: 1_765_000_000,
      updated_at: 1_765_000_500,
      deleted_at: null,
      ...profileOverrides,
    },
    fingerprint: {
      profile_id: profileOverrides?.id ?? "prof-cr-detail",
      engine_type: "chromium",
      preset_id: "win11-rtx3060-1080p",
      target_os: "windows",
      hardware: {
        preset_id: "win11-rtx3060-1080p",
        target_os: "windows",
        os_version: "10.0",
        display_label: "Windows 11 Desktop (RTX 3060)",
        gpu_summary: "RTX 3060",
        memory_gb: 16,
        properties: {},
      },
      network_policy: {
        auto_proxy_align: false,
        strict_proxy: true,
        timezone_override: null,
        locale_language_override: null,
        locale_region_override: null,
        geolocation_override: null,
        webrtc_ipv4_only: false,
      },
      custom_overrides: { "navigator.hardwareConcurrency": 12 },
      pinned_at: 1_765_000_000,
      revision: 1,
      updated_at: 1_765_000_000,
    },
    proxy: makeProxy({ id: "px-us", name: "US East" }),
    tags: [makeTag("tag-ads", "ads").tag],
    accounts: [],
    extension_ids: ["ext-cr-1"],
    runtime_status: "idle",
    engine_kind: "chromium",
    cdp_enabled: true,
    cdp_port: null,
    cdp_ws_url: null,
    ...rest,
  };
}

const SAMPLE_PRESETS: DevicePresetSummary[] = [
  {
    preset_id: "win11-rtx3060-1080p",
    target_os: "windows",
    os_version: "10.0",
    display_label: "Windows 11 Desktop (RTX 3060)",
    gpu_summary: "NVIDIA GeForce RTX 3060",
    cpu_cores: 8,
    memory_gb: 16,
    screen_width: 1920,
    screen_height: 1080,
    device_pixel_ratio: null,
  },
];

const SAMPLE_EXTENSIONS: ExtensionRecord[] = [
  {
    id: "ext-fx-xpi",
    addon_id: "fx-helper@example.org",
    name: "Firefox XPI Helper",
    version: "1.0.0",
    icon_rel_path: null,
    dir_rel_path: "extensions/ext-fx-xpi",
    enabled_by_default: true,
    engine_kind: "camoufox",
    revision: 1,
    created_at: 1_765_000_000,
    updated_at: 1_765_000_000,
    deleted_at: null,
  },
  {
    id: "ext-cr-1",
    addon_id: "cr-helper-001",
    name: "Chromium MV3 Helper",
    version: "2.1.0",
    icon_rel_path: null,
    dir_rel_path: "extensions/ext-cr-1",
    enabled_by_default: false,
    engine_kind: "chromium",
    revision: 1,
    created_at: 1_765_000_000,
    updated_at: 1_765_000_000,
    deleted_at: null,
  },
];

function createTestQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: 0 },
      mutations: { retry: false },
    },
  });
}

function renderWithClient(ui: React.ReactElement, queryClient?: QueryClient) {
  const client = queryClient ?? createTestQueryClient();
  const result = render(
    <QueryClientProvider client={client}>
      <TooltipProvider delayDuration={0}>
        {ui}
        <ToastViewport />
      </TooltipProvider>
    </QueryClientProvider>
  );
  return { ...result, queryClient: client };
}

function resetUiState() {
  useUiStore.setState({
    activeNav: "profiles",
    activeSettingsSection: "general",
    activeKernelEngineTab: "camoufox",
    profilesViewMode: "grid",
    proxiesViewMode: "grid",
    profileTablePrefs: {
      density: "comfortable",
      hiddenColumns: [],
      pinnedIds: [],
      views: [],
      templates: [],
    },
    selectedGroupId: null,
    selectedTagId: null,
    selectedEngineKind: null,
    searchQuery: "",
    quickCreateOpen: false,
    missingKernelPrompt: null,
    kernelDownload: null,
    kernelDownloadEngine: null,
    profileDrawer: {
      open: false,
      mode: "create",
      profileId: null,
      initialTab: "basic",
      focusField: null,
    },
    liveStatuses: {},
    toasts: [],
  });
}

function stubDefaultProfileApis(options?: {
  profiles?: ProfileListItem[];
  groups?: GroupWithCount[];
  tags?: TagWithCount[];
  proxies?: ProxyNode[];
  extensions?: ExtensionRecord[];
  presets?: DevicePresetSummary[];
  kernels?: KernelRecord[];
  detail?: ProfileDetailResponse;
}) {
  const profiles = options?.profiles ?? [];
  const groups = options?.groups ?? [makeGroup("grp-a", "Client A")];
  const tags = options?.tags ?? [makeTag("tag-ads", "ads")];
  const proxies = options?.proxies ?? [makeProxy({ id: "px-us", name: "US East" })];
  const extensions = options?.extensions ?? SAMPLE_EXTENSIONS;
  const presets = options?.presets ?? SAMPLE_PRESETS;
  const kernels = options?.kernels ?? [BASE_KERNEL];
  const detail = options?.detail ?? makeChromiumDetail();

  const listProfilesSpy = vi
    .spyOn(api, "listProfiles")
    .mockResolvedValue(profiles);
  vi.spyOn(api, "listGroups").mockResolvedValue(groups);
  vi.spyOn(api, "listTags").mockResolvedValue(tags);
  vi.spyOn(api, "listProxies").mockResolvedValue(proxies);
  vi.spyOn(api, "listExtensions").mockResolvedValue(extensions);
  vi.spyOn(api, "listDevicePresets").mockResolvedValue(presets);
  vi.spyOn(api, "listInstalledKernels").mockResolvedValue(kernels);
  vi.spyOn(api, "getProfileDetail").mockResolvedValue(detail);
  vi.spyOn(api, "listProfileAccounts").mockResolvedValue([]);
  vi.spyOn(api, "getProfileTotpCodes").mockResolvedValue([]);
  vi.spyOn(api, "getProxyUsage").mockResolvedValue({
    proxy_id: "px-us",
    count: 1,
    profile_ids: ["prof-1"],
    profile_names: ["Alpha"],
  });
  vi.spyOn(api, "inspectProfileDiskUsage").mockResolvedValue({
    profile_id: detail.profile.id,
    engine_kind: detail.engine_kind ?? "chromium",
    state_bytes: 1_024,
    safe_cache_bytes: 0,
    total_bytes: 1_024,
    estimated_entries_with_cache: 1,
    estimated_entries_without_cache: 1,
  });
  vi.spyOn(api, "previewFingerprintPreflight").mockResolvedValue({
    passed: true,
    can_force_ignore: true,
    diagnostics: [],
    blocking_errors: [],
    warnings: [],
    filtered_keys: [],
    resolved_network: {
      timezone: "America/New_York",
      latitude: 40.71,
      longitude: -74.0,
      accuracy: 50,
      locale_language: "en",
      locale_region: "US",
      locale_script: null,
      locale_all: "en-US",
      navigator_language: "en-US",
      accept_language: "en-US,en;q=0.9",
      webrtc_ipv4: "198.51.100.10",
      webrtc_ipv6: null,
      network_ipv4_only: true,
    },
    schema_source: "embedded_fallback",
  });
  const createProfileSpy = vi
    .spyOn(api, "createProfile")
    .mockResolvedValue(detail);
  const updateProfileSpy = vi
    .spyOn(api, "updateProfile")
    .mockResolvedValue(detail);
  const assignProxySpy = vi.spyOn(api, "assignProfileProxy").mockResolvedValue({
    ...detail.profile,
    proxy_usage: null,
    is_reused: false,
  });

  return {
    listProfilesSpy,
    createProfileSpy,
    updateProfileSpy,
    assignProxySpy,
  };
}

beforeEach(async () => {
  localStorage.clear();
  resetUiState();
  mockedWriteClipboard.mockReset();
  mockedWriteClipboard.mockResolvedValue(true);
  await changeAppLanguage("en-US");
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

// ============================================================================
// 1. profileSearch DSL
// ============================================================================
describe("1. profileSearch DSL", () => {
  const alpha = makeProfile({
    id: "prof-alpha-1",
    name: "Alpha Store",
    notes: "VIP checkout https://example.com:8080 at 12:30",
    group_id: "grp-a",
    proxy_id: "px-us",
    target_os: "windows",
    engine_kind: "camoufox",
    runtime_status: "idle",
    tag_ids: ["tag-ad", "tag-work"],
    created_at: Math.floor(Date.UTC(2026, 5, 15, 8, 0, 0) / 1000),
    last_used_at: Math.floor((NOW_MS - 45 * DAY_MS) / 1000),
  });
  const beta = makeProfile({
    id: "prof-cr-2",
    name: "Beta Crawler",
    notes: "Automation fleet",
    group_id: "grp-b",
    proxy_id: "px-gb",
    target_os: "macos",
    engine_kind: "chromium",
    runtime_status: "running",
    tag_ids: ["tag-ads", "tag-archived"],
    created_at: Math.floor(Date.UTC(2026, 4, 1, 8, 0, 0) / 1000),
    last_used_at: Math.floor((NOW_MS - 3 * DAY_MS) / 1000),
  });
  const gamma = makeProfile({
    id: "prof-cr-3",
    name: "Gamma Comma",
    notes: "Literal none tagged",
    group_id: "grp-ab",
    proxy_id: null,
    target_os: "linux",
    engine_kind: "chromium",
    runtime_status: "crashed",
    tag_ids: ["tag-lit-none"],
    created_at: Math.floor(Date.UTC(2026, 5, 18, 8, 0, 0) / 1000),
    last_used_at: null,
  });
  const delta = makeProfile({
    id: "prof-fx-4",
    name: "Delta Bare",
    notes: "No tags or group",
    group_id: "grp-c",
    proxy_id: null,
    target_os: "windows",
    engine_kind: "camoufox",
    runtime_status: "idle",
    tag_ids: [],
    created_at: Math.floor(Date.UTC(2026, 3, 1, 8, 0, 0) / 1000),
    last_used_at: null,
  });

  const all = [alpha, beta, gamma, delta];

  const ctx: ProfileQueryContext = {
    liveStatuses: {
      "prof-alpha-1": "starting",
      "prof-cr-2": "running",
      "prof-cr-3": "crashed",
      "prof-fx-4": "idle",
    },
    groupNames: new Map([
      ["grp-a", "Client A"],
      ["grp-b", "Client B"],
      ["grp-ab", "A, B"],
      ["grp-c", "Client C"],
    ]),
    tagNames: new Map([
      ["tag-ad", "ad"],
      ["tag-ads", "ads"],
      ["tag-work", "work"],
      ["tag-archived", "archived"],
      ["tag-lit-none", "none"],
    ]),
    proxies: new Map([
      ["px-us", { name: "US Residential", host: "198.51.100.4", country: "US" }],
      ["px-gb", { name: "London Static", host: "203.0.113.19", country: "GB" }],
    ]),
    now: NOW_MS,
  };

  const filterIds = (query: string) => {
    const parsed = parseProfileQuery(query);
    return all.filter((p) => matchesProfileQuery(p, parsed, ctx)).map((p) => p.id);
  };

  it("matches every supported field type and alias", () => {
    expect(PROFILE_SEARCH_FIELDS.length).toBeGreaterThanOrEqual(12);
    expect(PROFILE_SEARCH_EXAMPLES.length).toBeGreaterThanOrEqual(3);

    expect(filterIds("name:alpha")).toEqual(["prof-alpha-1"]);
    expect(filterIds("note:vip")).toEqual(["prof-alpha-1"]);
    expect(filterIds("notes:fleet")).toEqual(["prof-cr-2"]);
    expect(filterIds("id:prof-cr")).toEqual(["prof-cr-2", "prof-cr-3"]);
    expect(filterIds("tag:work")).toEqual(["prof-alpha-1"]);
    expect(filterIds("tags:archived")).toEqual(["prof-cr-2"]);
    expect(filterIds('group:"Client A"')).toEqual(["prof-alpha-1"]);
    expect(filterIds('folder:"Client B"')).toEqual(["prof-cr-2"]);
    expect(filterIds("proxy:london")).toEqual(["prof-cr-2"]);
    expect(filterIds("proxy:198.51")).toEqual(["prof-alpha-1"]);
    expect(filterIds("country:us")).toEqual(["prof-alpha-1"]);
    expect(filterIds("geo:gb")).toEqual(["prof-cr-2"]);
    expect(filterIds("os:macos")).toEqual(["prof-cr-2"]);
    expect(filterIds("engine:chromium")).toEqual(["prof-cr-2", "prof-cr-3"]);
    expect(filterIds("browser:camoufox")).toEqual(["prof-alpha-1", "prof-fx-4"]);
    expect(filterIds("status:running")).toEqual(["prof-alpha-1", "prof-cr-2"]);
    expect(filterIds("status:crashed")).toEqual(["prof-cr-3"]);
    expect(filterIds("status:stopped")).toEqual(["prof-fx-4"]);
  });

  it("supports negation (-, !, !=), or groups, exact =, none/any/never, and dates", () => {
    expect(filterIds("engine:chromium -tag:archived")).toEqual(["prof-cr-3"]);
    expect(filterIds("!proxy:none")).toEqual(["prof-alpha-1", "prof-cr-2"]);
    expect(filterIds("engine!=camoufox")).toEqual(["prof-cr-2", "prof-cr-3"]);
    expect(filterIds("os:macos or os:linux")).toEqual(["prof-cr-2", "prof-cr-3"]);
    expect(filterIds("os:macos,linux")).toEqual(["prof-cr-2", "prof-cr-3"]);
    expect(filterIds("tag:=ad")).toEqual(["prof-alpha-1"]);
    expect(filterIds("tag:ad")).toEqual(["prof-alpha-1", "prof-cr-2"]);
    expect(filterIds("proxy:none")).toEqual(["prof-cr-3", "prof-fx-4"]);
    expect(filterIds("proxy:any")).toEqual(["prof-alpha-1", "prof-cr-2"]);
    expect(filterIds("created:>=2026-06-15")).toEqual([
      "prof-alpha-1",
      "prof-cr-3",
    ]);
    expect(filterIds("created:2026-06-15")).toEqual(["prof-alpha-1"]);
    expect(filterIds("created:<2026-04-15")).toEqual(["prof-fx-4"]);
    expect(filterIds("launched:>30d")).toEqual(["prof-alpha-1"]);
    expect(filterIds("launched:<7d")).toEqual(["prof-cr-2"]);
    expect(filterIds("launched:never")).toEqual(["prof-cr-3", "prof-fx-4"]);
    expect(filterIds("lastlaunch:any")).toEqual(["prof-alpha-1", "prof-cr-2"]);
  });

  it("splits unquoted commas, keeps inner commas, and matches literal tag:\"none\"", () => {
    expect(filterIds('group:"Client A","Client B"')).toEqual([
      "prof-alpha-1",
      "prof-cr-2",
    ]);
    expect(filterIds('group:"A, B"')).toEqual(["prof-cr-3"]);
    expect(filterIds('tag:"none"')).toEqual(["prof-cr-3"]);
    expect(filterIds("tag:none")).toEqual(["prof-fx-4"]);
  });

  it("degrades invalid dates safely via free-text without silently widening results", () => {
    const parsed = parseProfileQuery("engine:chromium launched:notadate");
    expect(parsed.hasStructuredTerms).toBe(true);
    expect(parsed.groups).toHaveLength(2);
    expect(parsed.groups[1][0]).toMatchObject({
      type: "text",
      value: "launched:notadate",
      negated: false,
    });
    expect(filterIds("engine:chromium launched:notadate")).toEqual([]);
    expect(filterIds("engine:chromium launched!=notadate")).toEqual([]);
  });

  it("treats URLs and wall-clock times as plain free-text without throwing", () => {
    const urlParsed = parseProfileQuery("https://example.com:8080");
    expect(urlParsed.hasStructuredTerms).toBe(false);
    expect(filterIds("https://example.com:8080")).toEqual(["prof-alpha-1"]);

    const timeParsed = parseProfileQuery("12:30");
    expect(timeParsed.hasStructuredTerms).toBe(false);
    expect(filterIds("12:30")).toEqual(["prof-alpha-1"]);
  });
});

// ============================================================================
// 2. tablePrefs
// ============================================================================
describe("2. tablePrefs", () => {
  it("sanitizes corrupted localStorage and strips prototype-pollution keys", () => {
    localStorage.setItem(TABLE_PREFS_STORAGE_KEY, "{not-valid-json");
    expect(loadProfileTablePrefs()).toEqual({
      density: "comfortable",
      hiddenColumns: [],
      pinnedIds: [],
      views: [],
      templates: [],
    });

    const rawPayload = `{
      "density": "compact",
      "hiddenColumns": ["proxy", "bogus", "proxy", "notes"],
      "pinnedIds": ["p1", 123, "", "p1"],
      "views": [
        null,
        { "id": "bad-no-name" },
        {
          "id": "v-bad-eng",
          "name": "Bad",
          "query": "",
          "groupId": null,
          "tagId": null,
          "engineKind": "safari",
          "hiddenColumns": []
        },
        {
          "id": "v-ok",
          "name": "Valid View",
          "query": "os:windows",
          "groupId": null,
          "tagId": null,
          "engineKind": "chromium",
          "hiddenColumns": ["tags", "fake"]
        }
      ],
      "templates": [
        "corrupt",
        { "id": "t-bad-os", "name": "Bad OS", "engineType": "chromium", "targetOs": "dos" },
        {
          "id": "t-bad-tags",
          "name": "Bad Tags",
          "engineType": "chromium",
          "targetOs": "windows",
          "presetId": null,
          "groupId": null,
          "tagIds": ["t1", 99],
          "proxyId": null,
          "notes": "",
          "startupUrls": [],
          "uboEnabled": false,
          "cdpEnabled": false,
          "autoProxyAlign": true,
          "strictProxy": null,
          "webrtcIpv4Only": true,
          "extensionIds": [],
          "customOverrides": {},
          "createdAt": 1765000000
        },
        {
          "id": "t-ok",
          "name": "Safe Tpl",
          "engineType": "chromium",
          "targetOs": "windows",
          "presetId": null,
          "groupId": null,
          "tagIds": ["t1", "t1"],
          "proxyId": null,
          "notes": "hi",
          "startupUrls": ["https://example.com"],
          "uboEnabled": false,
          "cdpEnabled": true,
          "autoProxyAlign": true,
          "strictProxy": null,
          "webrtcIpv4Only": true,
          "extensionIds": ["ext-cr-1"],
          "customOverrides": {
            "__proto__": { "polluted": true },
            "constructor": { "bad": 1 },
            "prototype": { "bad": 2 },
            "safeKey": 42
          },
          "createdAt": 1765000000
        }
      ]
    }`;

    localStorage.setItem(TABLE_PREFS_STORAGE_KEY, rawPayload);
    const loaded = loadProfileTablePrefs();

    expect(loaded.density).toBe("compact");
    expect(loaded.hiddenColumns).toEqual(["proxy", "notes"]);
    expect(loaded.pinnedIds).toEqual(["p1"]);
    expect(loaded.views).toHaveLength(1);
    expect(loaded.views[0].id).toBe("v-ok");
    expect(loaded.views[0].hiddenColumns).toEqual(["tags"]);
    expect(loaded.templates).toHaveLength(1);
    expect(loaded.templates[0].id).toBe("t-ok");
    expect(loaded.templates[0].kernelVersion).toBeNull();
    expect(loaded.templates[0].tagIds).toEqual(["t1"]);
    const overrides = loaded.templates[0].customOverrides;
    expect(Object.keys(overrides)).toEqual(["safeKey"]);
    expect(Object.prototype.hasOwnProperty.call(overrides, "__proto__")).toBe(
      false
    );
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(overrides.safeKey).toBe(42);
  });

  it("loads legacy ProfileTemplate without kernelVersion as null and trims valid strings", () => {
    const baseFields = {
      engineType: "chromium",
      targetOs: "windows",
      presetId: null,
      groupId: null,
      tagIds: [],
      proxyId: null,
      notes: "",
      startupUrls: [],
      uboEnabled: false,
      cdpEnabled: true,
      autoProxyAlign: true,
      strictProxy: null,
      webrtcIpv4Only: true,
      extensionIds: [],
      customOverrides: {},
      createdAt: 1_765_000_000,
    };
    localStorage.setItem(
      TABLE_PREFS_STORAGE_KEY,
      JSON.stringify({
        density: "comfortable",
        hiddenColumns: [],
        pinnedIds: [],
        views: [],
        templates: [
          { ...baseFields, id: "tpl-legacy", name: "Legacy No Kernel" },
          {
            ...baseFields,
            id: "tpl-pinned",
            name: "Pinned Kernel",
            kernelVersion: "  155.0.8059.31-v0.5.1  ",
          },
          {
            ...baseFields,
            id: "tpl-blank",
            name: "Blank Kernel",
            kernelVersion: "   ",
          },
        ],
      })
    );

    const loaded = loadProfileTablePrefs();
    expect(loaded.templates).toHaveLength(3);
    expect(loaded.templates[0]).toMatchObject({
      id: "tpl-legacy",
      kernelVersion: null,
    });
    expect(loaded.templates[1]).toMatchObject({
      id: "tpl-pinned",
      kernelVersion: "155.0.8059.31-v0.5.1",
    });
    expect(loaded.templates[2]).toMatchObject({
      id: "tpl-blank",
      kernelVersion: null,
    });
  });

  it("generates unique IDs in a tight same-ms loop (including fallback counter)", () => {
    vi.spyOn(Date, "now").mockReturnValue(1_765_000_000_000);
    const originalCrypto = globalThis.crypto;

    let views: SavedProfileView[] = [];
    for (let i = 0; i < 10; i += 1) {
      const res = upsertSavedView(views, {
        name: `UUID View ${i}`,
        query: "",
        groupId: null,
        tagId: null,
        engineKind: null,
        hiddenColumns: [],
      });
      expect(res.ok).toBe(true);
      if (res.ok) views = res.items;
    }
    expect(new Set(views.map((v) => v.id)).size).toBe(10);

    vi.stubGlobal("crypto", {});
    try {
      let fallbackViews: SavedProfileView[] = [];
      for (let i = 0; i < 10; i += 1) {
        const res = upsertSavedView(fallbackViews, {
          name: `Fallback ${i}`,
          query: "",
          groupId: null,
          tagId: null,
          engineKind: null,
          hiddenColumns: [],
        });
        expect(res.ok).toBe(true);
        if (res.ok) fallbackViews = res.items;
      }
      expect(new Set(fallbackViews.map((v) => v.id)).size).toBe(10);
    } finally {
      vi.stubGlobal("crypto", originalCrypto);
    }
  });

  it("enforces TABLE_VIEW_LIMIT (24) and TEMPLATE_LIMIT (32) with overwrite at limit", () => {
    expect(TABLE_VIEW_LIMIT).toBe(24);
    expect(TEMPLATE_LIMIT).toBe(32);

    expect(
      upsertSavedView([], {
        name: "   ",
        query: "",
        groupId: null,
        tagId: null,
        engineKind: null,
        hiddenColumns: [],
      })
    ).toEqual({ ok: false, reason: "empty" });

    let views: SavedProfileView[] = [];
    for (let i = 0; i < TABLE_VIEW_LIMIT; i += 1) {
      const res = upsertSavedView(views, {
        name: `View ${i}`,
        query: `id:p${i}`,
        groupId: null,
        tagId: null,
        engineKind: null,
        hiddenColumns: [],
      });
      expect(res.ok).toBe(true);
      if (res.ok) views = res.items;
    }
    const existingId = views[0].id;
    expect(
      upsertSavedView(views, {
        name: "View Overflow",
        query: "",
        groupId: null,
        tagId: null,
        engineKind: null,
        hiddenColumns: [],
      })
    ).toEqual({ ok: false, reason: "limit" });

    const overwriteView = upsertSavedView(views, {
      name: "VIEW 0",
      query: "status:running",
      groupId: null,
      tagId: null,
      engineKind: "chromium",
      hiddenColumns: ["proxy"],
    });
    expect(overwriteView.ok).toBe(true);
    if (overwriteView.ok) {
      expect(overwriteView.items).toHaveLength(TABLE_VIEW_LIMIT);
      expect(overwriteView.items[0].id).toBe(existingId);
      expect(overwriteView.items[0].query).toBe("status:running");
    }

    expect(
      upsertProfileTemplate([], makeTemplateInput({ name: "  " }))
    ).toEqual({ ok: false, reason: "empty" });

    let templates: ProfileTemplate[] = [];
    for (let i = 0; i < TEMPLATE_LIMIT; i += 1) {
      const res = upsertProfileTemplate(
        templates,
        makeTemplateInput({ name: `Tpl ${i}` })
      );
      expect(res.ok).toBe(true);
      if (res.ok) templates = res.items;
    }
    const firstTplId = templates[0].id;
    expect(
      upsertProfileTemplate(
        templates,
        makeTemplateInput({ name: "Tpl Overflow" })
      )
    ).toEqual({ ok: false, reason: "limit" });

    const overwriteTpl = upsertProfileTemplate(
      templates,
      makeTemplateInput({ name: "tpl 0", notes: "Updated" })
    );
    expect(overwriteTpl.ok).toBe(true);
    if (overwriteTpl.ok) {
      expect(overwriteTpl.items).toHaveLength(TEMPLATE_LIMIT);
      expect(overwriteTpl.items[0].id).toBe(firstTplId);
      expect(overwriteTpl.items[0].notes).toBe("Updated");
    }
  });

  it("handles togglePinnedIds, pinnedFirst, selectIdRange, and invertIdSelection", () => {
    expect(togglePinnedIds(["p1"], ["p2", "p3"])).toEqual(["p1", "p2", "p3"]);
    expect(togglePinnedIds(["p1", "p2"], ["p1", "p2"])).toEqual([]);

    const rows = [{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }];
    expect(
      pinnedFirst(rows, (r) => r.id, new Set(["c", "a"])).map((r) => r.id)
    ).toEqual(["a", "c", "b", "d"]);

    const ids = ["p1", "p2", "p3", "p4"];
    const ranged = selectIdRange(ids, new Set(["p1"]), "p1", "p3", true, true);
    expect([...ranged]).toEqual(["p1", "p2", "p3"]);

    const backUncheck = selectIdRange(ids, ranged, "p3", "p2", false, true);
    expect([...backUncheck]).toEqual(["p1"]);

    expect([...invertIdSelection(ids, new Set(["p1", "p3"]))]).toEqual([
      "p2",
      "p4",
    ]);
  });
});

// ============================================================================
// 3. ProfilesView UI integration
// ============================================================================
describe("3. ProfilesView UI integration", () => {
  const profiles = [
    makeProfile({
      id: "prof-1",
      name: "Alpha Firefox",
      engine_kind: "camoufox",
      group_id: "grp-a",
      proxy_id: "px-us",
      tag_ids: ["tag-ads"],
    }),
    makeProfile({
      id: "prof-2",
      name: "Beta Chromium",
      engine_kind: "chromium",
      group_id: "grp-a",
      proxy_id: null,
      tag_ids: ["tag-archived"],
    }),
    makeProfile({
      id: "prof-3",
      name: "Gamma Chromium Active",
      engine_kind: "chromium",
      group_id: null,
      proxy_id: null,
      tag_ids: [],
    }),
    makeProfile({
      id: "prof-4",
      name: "Delta Firefox",
      engine_kind: "camoufox",
      group_id: null,
      proxy_id: null,
      tag_ids: [],
    }),
  ];

  const tags = [makeTag("tag-ads", "ads"), makeTag("tag-archived", "archived")];

  it("opens DSL help popover, inserts example, and filters structured queries client-side", async () => {
    const { listProfilesSpy } = stubDefaultProfileApis({ profiles, tags });
    renderWithClient(<ProfilesView bootstrap={makeBootstrap()} />);
    await screen.findByTestId("profile-row-prof-1");

    fireEvent.click(screen.getByTestId("profiles-search-help-btn"));
    const popover = await screen.findByTestId("profiles-search-help-popover");
    expect(popover).toHaveTextContent("engine");

    const exampleBtn = within(popover).getByRole("button", {
      name: PROFILE_SEARCH_EXAMPLES[0],
    });
    fireEvent.click(exampleBtn);

    const searchInput = screen.getByRole("textbox", { name: "Search" });
    expect(searchInput).toHaveValue(PROFILE_SEARCH_EXAMPLES[0]);

    fireEvent.change(searchInput, {
      target: { value: "engine:chromium -tag:archived" },
    });

    await waitFor(() => {
      expect(screen.queryByTestId("profile-row-prof-1")).not.toBeInTheDocument();
      expect(screen.queryByTestId("profile-row-prof-2")).not.toBeInTheDocument();
      expect(screen.getByTestId("profile-row-prof-3")).toBeInTheDocument();
    });

    const lastCall = listProfilesSpy.mock.calls.at(-1)?.[0];
    expect(lastCall?.search ?? null).toBeNull();
  });

  it("creates, applies, deletes saved views and shows limit warning toast on 25th view", async () => {
    stubDefaultProfileApis({ profiles, tags });
    renderWithClient(<ProfilesView bootstrap={makeBootstrap()} />);
    await screen.findByTestId("profile-row-prof-1");

    act(() => {
      useUiStore.getState().setSearchQuery("engine:chromium");
    });

    fireEvent.click(screen.getByTestId("profiles-views-btn"));
    const nameInput = await screen.findByTestId("save-view-name-input");
    fireEvent.change(nameInput, { target: { value: "Chromium Only" } });
    fireEvent.click(screen.getByTestId("save-view-submit-btn"));

    await waitFor(() => {
      expect(useUiStore.getState().profileTablePrefs.views).toHaveLength(1);
    });
    const savedId = useUiStore.getState().profileTablePrefs.views[0].id;

    act(() => {
      useUiStore.getState().setSearchQuery("");
    });
    expect(useUiStore.getState().searchQuery).toBe("");

    fireEvent.click(screen.getByTestId(`saved-view-apply-${savedId}`));
    expect(useUiStore.getState().searchQuery).toBe("engine:chromium");

    // Re-open Saved Views popover if apply closed it
    if (!screen.queryByTestId(`saved-view-delete-${savedId}`)) {
      fireEvent.click(screen.getByTestId("profiles-views-btn"));
    }
    fireEvent.click(
      await screen.findByTestId(`saved-view-delete-${savedId}`)
    );
    expect(useUiStore.getState().profileTablePrefs.views).toHaveLength(0);

    const fullViews: SavedProfileView[] = Array.from(
      { length: TABLE_VIEW_LIMIT },
      (_, idx) => ({
        id: `seed-view-${idx}`,
        name: `Seed ${idx}`,
        query: "",
        groupId: null,
        tagId: null,
        engineKind: null,
        hiddenColumns: [],
      })
    );
    act(() => {
      useUiStore.setState((state) => ({
        toasts: [],
        profileTablePrefs: { ...state.profileTablePrefs, views: fullViews },
      }));
    });

    const inputAtLimit = screen.getByTestId("save-view-name-input");
    fireEvent.change(inputAtLimit, { target: { value: "Overflow 25" } });
    fireEvent.click(screen.getByTestId("save-view-submit-btn"));

    await waitFor(() => {
      expect(
        useUiStore.getState().toasts.some((toast) => toast.tone === "warning")
      ).toBe(true);
    });
    expect(useUiStore.getState().profileTablePrefs.views).toHaveLength(
      TABLE_VIEW_LIMIT
    );
  });

  it("pins rows, toggles density, scopes columns by view mode, and runs Shift-range + invert", async () => {
    const user = userEvent.setup();
    stubDefaultProfileApis({ profiles, tags });
    renderWithClient(<ProfilesView bootstrap={makeBootstrap()} />);
    await screen.findByTestId("profile-row-prof-3");

    // Pin prof-3 via row more menu
    await user.click(screen.getByTestId("profile-menu-btn-prof-3"));
    await user.click(await screen.findByTestId("profile-menu-pin-prof-3"));

    await screen.findByTestId("profile-pinned-badge-prof-3");
    const grid = screen.getByTestId("profiles-card-grid");
    const row3 = screen.getByTestId("profile-row-prof-3");
    const row1 = screen.getByTestId("profile-row-prof-1");
    expect(
      Boolean(row3.compareDocumentPosition(row1) & Node.DOCUMENT_POSITION_FOLLOWING)
    ).toBe(true);

    // Unpin so order returns to prof-1..prof-4 for Shift-range check
    act(() => {
      useUiStore.getState().toggleProfilePins(["prof-3"]);
    });

    // Density & view-aware columns in Grid mode
    fireEvent.click(screen.getByTestId("profiles-display-btn"));
    fireEvent.click(await screen.findByTestId("profiles-density-compact"));
    expect(grid).toHaveAttribute("data-density", "compact");

    expect(screen.getByTestId("profiles-col-toggle-proxy")).toBeInTheDocument();
    expect(screen.getByTestId("profiles-col-toggle-tags")).toBeInTheDocument();
    expect(
      screen.queryByTestId("profiles-col-toggle-group")
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("profiles-col-toggle-notes")
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("profiles-col-toggle-proxy"));
    expect(useUiStore.getState().profileTablePrefs.hiddenColumns).toContain(
      "proxy"
    );
    fireEvent.click(await screen.findByTestId("profiles-cols-reset-btn"));
    expect(useUiStore.getState().profileTablePrefs.hiddenColumns).toEqual([]);

    // Close popover, switch to List mode, verify list-scoped toggles
    fireEvent.click(screen.getByTestId("profiles-display-btn"));
    fireEvent.click(screen.getByTestId("profiles-layout-list"));
    await waitFor(() => {
      const table = document.querySelector('table[data-density="compact"]');
      expect(table).not.toBeNull();
    });

    fireEvent.click(screen.getByTestId("profiles-display-btn"));
    expect(
      await screen.findByTestId("profiles-col-toggle-group")
    ).toBeInTheDocument();
    expect(screen.getByTestId("profiles-col-toggle-notes")).toBeInTheDocument();
    expect(
      screen.queryByTestId("profiles-col-toggle-tags")
    ).not.toBeInTheDocument();

    // Shift-range selection (prof-1 -> prof-3) + Invert -> only prof-4
    fireEvent.click(screen.getByTestId("profile-select-prof-1"));
    fireEvent.click(screen.getByTestId("profile-select-prof-3"), {
      shiftKey: true,
    });

    expect(screen.getByTestId("profile-select-prof-1")).toBeChecked();
    expect(screen.getByTestId("profile-select-prof-2")).toBeChecked();
    expect(screen.getByTestId("profile-select-prof-3")).toBeChecked();
    expect(screen.getByTestId("profile-select-prof-4")).not.toBeChecked();

    fireEvent.click(await screen.findByTestId("dock-invert-selection"));

    expect(screen.getByTestId("profile-select-prof-1")).not.toBeChecked();
    expect(screen.getByTestId("profile-select-prof-2")).not.toBeChecked();
    expect(screen.getByTestId("profile-select-prof-3")).not.toBeChecked();
    expect(screen.getByTestId("profile-select-prof-4")).toBeChecked();
  });
});

// ============================================================================
// 4. ProfileDrawer + QuickCreateProfileModal templates & bulk round-robin
// ============================================================================
describe("4. ProfileDrawer & QuickCreateProfileModal templates and bulk round-robin", () => {
  it("saves full ProfileTemplate from ProfileDrawer and warns at TEMPLATE_LIMIT (32)", async () => {
    const detail = makeChromiumDetail();
    const { updateProfileSpy } = stubDefaultProfileApis({ detail });
    renderWithClient(<ProfileDrawer bootstrap={makeBootstrap()} />);

    act(() => {
      useUiStore.getState().openEditProfileDrawer(detail.profile.id, "basic");
    });

    await screen.findByTestId("drawer-engine-badge");
    fireEvent.click(screen.getByTestId("profile-drawer-save-template-btn"));
    const nameInput = await screen.findByTestId(
      "profile-drawer-template-name-input"
    );
    fireEvent.change(nameInput, { target: { value: "Checkout Gold" } });
    fireEvent.keyDown(nameInput, { key: "Enter" });

    await waitFor(() => {
      expect(useUiStore.getState().profileTablePrefs.templates).toHaveLength(1);
    });
    expect(updateProfileSpy).not.toHaveBeenCalled();

    const saved = useUiStore.getState().profileTablePrefs.templates[0];
    expect(saved).toMatchObject({
      name: "Checkout Gold",
      engineType: "chromium",
      kernelVersion: null,
      targetOs: "windows",
      presetId: "win11-rtx3060-1080p",
      groupId: "grp-a",
      proxyId: "px-us",
      tagIds: ["tag-ads"],
      notes: "VIP checkout template",
      startupUrls: ["https://shop.example.com", "https://admin.example.com"],
      uboEnabled: false,
      cdpEnabled: true,
      autoProxyAlign: false,
      strictProxy: true,
      webrtcIpv4Only: false,
      extensionIds: ["ext-cr-1"],
      customOverrides: { "navigator.hardwareConcurrency": 12 },
    });

    const fullTemplates: ProfileTemplate[] = Array.from(
      { length: TEMPLATE_LIMIT },
      (_, idx) => ({
        id: `tpl-${idx}`,
        createdAt: 1_765_000_000 + idx,
        ...makeTemplateInput({ name: `Saved ${idx}` }),
      })
    );
    act(() => {
      useUiStore.setState((state) => ({
        toasts: [],
        profileTablePrefs: {
          ...state.profileTablePrefs,
          templates: fullTemplates,
        },
      }));
    });

    fireEvent.click(screen.getByTestId("profile-drawer-save-template-btn"));
    const limitInput = await screen.findByTestId(
      "profile-drawer-template-name-input"
    );
    fireEvent.change(limitInput, { target: { value: "Template 33" } });
    fireEvent.click(screen.getByTestId("profile-drawer-template-confirm-btn"));

    await waitFor(() => {
      expect(
        useUiStore.getState().toasts.some((toast) => toast.tone === "warning")
      ).toBe(true);
    });
    expect(useUiStore.getState().profileTablePrefs.templates).toHaveLength(
      TEMPLATE_LIMIT
    );
  });

  it("isolates cross-engine extensions, scrubs stale IDs, deletes templates, and uses healthy RR", async () => {
    expect(MAX_BULK_PROFILES).toBe(50);

    const user = userEvent.setup();
    const proxies = [
      makeProxy({ id: "px-ok-1", name: "Healthy 1", health_status: "ok" }),
      makeProxy({ id: "px-dead", name: "Dead Node", health_status: "error" }),
      makeProxy({ id: "px-warn-2", name: "Warn 2", health_status: "warn" }),
    ];
    const groups = [makeGroup("grp-live", "Live Group")];
    const tags = [makeTag("tag-live", "live")];

    const { createProfileSpy } = stubDefaultProfileApis({
      proxies,
      groups,
      tags,
      extensions: SAMPLE_EXTENSIONS,
      presets: SAMPLE_PRESETS,
    });

    const mixedTemplate: ProfileTemplate = {
      id: "tpl-mixed",
      createdAt: 1_765_000_000,
      name: "Mixed Chromium",
      engineType: "chromium",
      kernelVersion: null,
      targetOs: "windows",
      presetId: "preset-deleted",
      groupId: "grp-deleted",
      tagIds: ["tag-live", "tag-deleted"],
      proxyId: "proxy-deleted",
      notes: "Imported template",
      startupUrls: ["https://target.example.com"],
      uboEnabled: true,
      cdpEnabled: true,
      autoProxyAlign: false,
      strictProxy: true,
      webrtcIpv4Only: false,
      extensionIds: ["ext-fx-xpi", "ext-cr-1"],
      customOverrides: { "navigator.deviceMemory": 8 },
    };

    act(() => {
      useUiStore.setState((state) => ({
        quickCreateOpen: true,
        profileTablePrefs: {
          ...state.profileTablePrefs,
          templates: [mixedTemplate],
        },
      }));
    });

    renderWithClient(
      <QuickCreateProfileModal
        proxies={proxies}
        groups={groups}
        activeKernelVersion="v159.0-beta.43"
        activeChromiumKernelVersion="155.0.8059.31"
      />
    );

    const modal = await screen.findByTestId("quick-create-profile-modal");
    await user.click(within(modal).getByTestId("quick-create-template-select"));
    const option = await screen.findByRole("option", {
      name: /Mixed Chromium/i,
    });
    await user.click(option);

    // Wait for async extensions/tags/presets queries triggered by template selection
    await waitFor(() => {
      expect(api.listExtensions).toHaveBeenCalled();
      expect(api.listTags).toHaveBeenCalled();
      expect(api.listDevicePresets).toHaveBeenCalled();
    });

    fireEvent.change(within(modal).getByTestId("quick-create-name-input"), {
      target: { value: "From Template" },
    });
    fireEvent.click(within(modal).getByTestId("quick-create-submit"));

    await waitFor(() => {
      expect(createProfileSpy).toHaveBeenCalledTimes(1);
    });
    const req = createProfileSpy.mock.calls[0][0];
    expect(req.engine_kind).toBe("chromium");
    expect(req.ubo_enabled).toBe(false);
    expect(req.cdp_enabled).toBe(true);
    expect(req.group_id).toBeNull();
    expect(req.proxy_id).toBeNull();
    expect(req.preset_id).toBeNull();
    expect(req.tag_ids).toEqual(["tag-live"]);
    expect(req.extension_ids).toEqual(["ext-cr-1"]);
    expect(req.extension_ids).not.toContain("ext-fx-xpi");

    // Re-open to test delete template button & healthy-only round-robin batch
    createProfileSpy.mockClear();
    act(() => {
      useUiStore.getState().openQuickCreateModal();
    });

    const modal2 = await screen.findByTestId("quick-create-profile-modal");
    await user.click(within(modal2).getByTestId("quick-create-template-select"));
    await user.click(
      await screen.findByRole("option", { name: /Mixed Chromium/i })
    );
    fireEvent.click(
      await within(modal2).findByTestId("quick-create-template-delete-btn")
    );
    await waitFor(() => {
      expect(useUiStore.getState().profileTablePrefs.templates).toHaveLength(0);
    });
    expect(
      useUiStore
        .getState()
        .toasts.some((toast) => toast.message.includes("Mixed Chromium"))
    ).toBe(true);

    // Bulk create 4 profiles with round-robin (must skip px-dead)
    fireEvent.change(within(modal2).getByTestId("quick-create-name-input"), {
      target: { value: "Batch Node" },
    });
    fireEvent.change(within(modal2).getByTestId("quick-create-batch-count"), {
      target: { value: "4" },
    });
    const rrCheckbox = await within(modal2).findByTestId(
      "quick-create-round-robin-proxies"
    );
    fireEvent.click(rrCheckbox);
    fireEvent.click(within(modal2).getByTestId("quick-create-submit"));

    await waitFor(() => {
      expect(createProfileSpy).toHaveBeenCalledTimes(4);
    });
    const assignedProxies = createProfileSpy.mock.calls.map(
      (call) => call[0].proxy_id
    );
    expect(assignedProxies).toEqual([
      "px-ok-1",
      "px-warn-2",
      "px-ok-1",
      "px-warn-2",
    ]);
    expect(assignedProxies).not.toContain("px-dead");
  });

  it("resumes an interrupted batch at the first unacknowledged request, even across multiple retries", async () => {
    const proxies = ["p1", "p2"].map((id) => makeProxy({ id, health_status: "ok" }));
    const { createProfileSpy } = stubDefaultProfileApis({ proxies });
    const detail = makeChromiumDetail();
    createProfileSpy
      .mockResolvedValueOnce(detail)                  // Batch 1
      .mockRejectedValueOnce(new Error("interrupted")) // Batch 2
      .mockResolvedValueOnce(detail)                  // Batch 2 retried
      .mockRejectedValueOnce(new Error("interrupted")); // Batch 3

    const queryClient = createTestQueryClient();
    const ui = (pool: typeof proxies) => (
      <QueryClientProvider client={queryClient}>
        <TooltipProvider delayDuration={0}>
          <QuickCreateProfileModal proxies={pool} groups={[]} activeKernelVersion={BASE_KERNEL.version} />
        </TooltipProvider>
      </QueryClientProvider>
    );
    act(() => useUiStore.getState().openQuickCreateModal());
    const { rerender } = render(ui(proxies));
    fireEvent.change(screen.getByTestId("quick-create-name-input"), { target: { value: "Batch" } });
    fireEvent.change(screen.getByTestId("quick-create-batch-count"), { target: { value: "4" } });
    fireEvent.click(screen.getByTestId("quick-create-round-robin-proxies"));
    fireEvent.click(screen.getByTestId("quick-create-submit"));

    const retry = await screen.findByRole("button", { name: "Retry remaining (3)" });
    expect(screen.getByRole("status")).toHaveTextContent("1 of 4 profiles have been created.");
    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.queryByTestId("quick-create-name-input")).not.toBeInTheDocument();

    // A live query/selection update must not renumber the pinned requests or change proxy rotation.
    rerender(ui([proxies[1]]));
    act(() => useUiStore.setState({ selectedGroupId: "changed-elsewhere" }));
    fireEvent.click(retry);
    const retryAgain = await screen.findByRole("button", { name: "Retry remaining (2)" });
    expect(screen.getByRole("status")).toHaveTextContent("2 of 4 profiles have been created.");
    fireEvent.click(retryAgain);
    await waitFor(() => expect(useUiStore.getState().quickCreateOpen).toBe(false));
    expect(createProfileSpy.mock.calls.map(([req]) => [req.name, req.proxy_id, req.group_id])).toEqual([
      ["Batch 1", "p1", null], ["Batch 2", "p2", null],
      ["Batch 2", "p2", null], ["Batch 3", "p1", null],
      ["Batch 3", "p1", null], ["Batch 4", "p2", null],
    ]);
    expect(useUiStore.getState().toasts.filter(toast => toast.tone === "success")).toHaveLength(1);
  });

  it("protects a named draft on the install detour and sends an empty list for unselected tags", async () => {
    const { createProfileSpy } = stubDefaultProfileApis();
    act(() => useUiStore.getState().openQuickCreateModal());
    renderWithClient(<QuickCreateProfileModal proxies={[]} groups={[]} />);
    const input = await screen.findByTestId("quick-create-name-input");
    fireEvent.change(input, { target: { value: "Review draft" } });
    fireEvent.click(screen.getByTestId("quick-create-open-kernels-btn"));
    const prompt = await screen.findByRole("dialog", { name: "Leave this draft?" });
    fireEvent.click(within(prompt).getByRole("button", { name: "Keep editing" }));
    expect(input).toHaveValue("Review draft");
    expect(createProfileSpy).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("quick-create-submit"));
    await waitFor(() => expect(useUiStore.getState().quickCreateOpen).toBe(false));
    expect(createProfileSpy).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      name: "Review draft", tag_ids: [],
    }));
  });

  it("keeps batch size through cancelled dismissal and only navigates on explicit discard", async () => {
    const { createProfileSpy } = stubDefaultProfileApis();
    act(() => useUiStore.getState().openQuickCreateModal());
    renderWithClient(<QuickCreateProfileModal proxies={[]} groups={[]} />);
    const count = await screen.findByTestId("quick-create-batch-count");
    fireEvent.change(count, { target: { value: "3" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.click(await screen.findByRole("button", { name: "Keep editing" }));
    expect(count).toHaveValue("3");
    fireEvent.click(screen.getByTestId("quick-create-open-kernels-btn"));
    fireEvent.click(await screen.findByRole("button", { name: "Discard and go to Kernels" }));
    expect(useUiStore.getState().quickCreateOpen).toBe(false);
    expect(useUiStore.getState().activeSettingsSection).toBe("kernels");
    expect(createProfileSpy).not.toHaveBeenCalled();
  });

  it("keeps the draft editable on first-item failure; closing a partial batch never runs the remainder", async () => {
    const { createProfileSpy } = stubDefaultProfileApis();
    createProfileSpy
      .mockRejectedValueOnce(new Error("first"))
      .mockResolvedValueOnce(makeChromiumDetail())
      .mockRejectedValueOnce(new Error("second"));
    act(() => useUiStore.getState().openQuickCreateModal());
    renderWithClient(<QuickCreateProfileModal proxies={[]} groups={[]} activeKernelVersion={BASE_KERNEL.version} />);

    fireEvent.change(screen.getByTestId("quick-create-name-input"), { target: { value: "Old" } });
    fireEvent.change(screen.getByTestId("quick-create-batch-count"), { target: { value: "2" } });
    fireEvent.click(screen.getByTestId("quick-create-submit"));
    await screen.findByRole("alert");
    expect(screen.queryByTestId("quick-create-retry")).not.toBeInTheDocument();
    fireEvent.change(screen.getByTestId("quick-create-name-input"), { target: { value: "Renamed" } });
    fireEvent.click(screen.getByTestId("quick-create-submit"));
    await screen.findByTestId("quick-create-retry");
    // Footer button, not the dialog's icon button.
    fireEvent.click(screen.getByText("Close", { selector: "button" }));
    await waitFor(() => expect(useUiStore.getState().quickCreateOpen).toBe(false));
    expect(useUiStore.getState().toasts.filter(toast => toast.tone === "success")).toHaveLength(0);

    act(() => useUiStore.getState().openQuickCreateModal());
    const input = await screen.findByTestId("quick-create-name-input");
    fireEvent.change(input, { target: { value: "Fresh" } });
    fireEvent.click(screen.getByTestId("quick-create-submit"));
    await waitFor(() => expect(useUiStore.getState().quickCreateOpen).toBe(false));
    expect(createProfileSpy.mock.calls.map(([req]) => req.name)).toEqual(["Old 1", "Renamed 1", "Renamed 2", "Fresh"]);
  });

  it("ProfileDrawer Save Template captures pinned kernelVersion", async () => {
    const chromiumKernel: KernelRecord = {
      ...BASE_KERNEL,
      version: "155.0.8059.31-v0.5.1",
      firefox_major: 155,
      engine_kind: "chromium",
      dialect: "apostate",
      ubo_rel_path: null,
    };
    const detail = makeChromiumDetail({
      profileOverrides: { kernel_version: "155.0.8059.31-v0.5.1" },
    });
    stubDefaultProfileApis({
      detail,
      kernels: [BASE_KERNEL, chromiumKernel],
    });

    renderWithClient(
      <ProfileDrawer
        bootstrap={makeBootstrap({ active_chromium_kernel: chromiumKernel })}
      />
    );
    act(() => {
      useUiStore.getState().openEditProfileDrawer(detail.profile.id, "basic");
    });

    await screen.findByTestId("drawer-engine-kernel-card");
    fireEvent.click(screen.getByTestId("profile-drawer-save-template-btn"));
    const nameInput = await screen.findByTestId(
      "profile-drawer-template-name-input"
    );
    fireEvent.change(nameInput, { target: { value: "Pinned Cr" } });
    fireEvent.click(screen.getByTestId("profile-drawer-template-confirm-btn"));

    await waitFor(() => {
      expect(useUiStore.getState().profileTablePrefs.templates).toHaveLength(1);
    });
    expect(
      useUiStore.getState().profileTablePrefs.templates[0].kernelVersion
    ).toBe("155.0.8059.31-v0.5.1");
  });

  it(
    "QuickCreate shows missing-engine badge/hint with deep-link and applies or scrubs template kernelVersion",
    async () => {
    const user = userEvent.setup();
    const chromiumKernel: KernelRecord = {
      ...BASE_KERNEL,
      version: "apostate-v0.5.1",
      firefox_major: 155,
      engine_kind: "chromium",
      dialect: "apostate",
      ubo_rel_path: null,
    };
    const { createProfileSpy } = stubDefaultProfileApis({
      kernels: [BASE_KERNEL, chromiumKernel],
    });

    // 1. Missing Chromium badge + inline hint + deep-link button
    act(() => {
      useUiStore.setState({ quickCreateOpen: true });
    });
    const { unmount } = renderWithClient(
      <QuickCreateProfileModal
        proxies={[]}
        groups={[]}
        activeKernelVersion={BASE_KERNEL.version}
        activeChromiumKernelVersion={null}
      />
    );
    const modal = await screen.findByTestId("quick-create-profile-modal");
    expect(
      within(modal).queryByTestId("quick-create-engine-missing-camoufox")
    ).not.toBeInTheDocument();
    expect(
      within(modal).getByTestId("quick-create-engine-missing-chromium")
    ).toHaveTextContent("Not installed");

    fireEvent.click(within(modal).getByTestId("quick-create-engine-chromium"));
    expect(
      within(modal).getByTestId("quick-create-missing-engine-hint")
    ).toBeInTheDocument();
    fireEvent.click(
      within(modal).getByTestId("quick-create-open-kernels-btn")
    );
    expect(useUiStore.getState().quickCreateOpen).toBe(false);
    expect(useUiStore.getState().activeNav).toBe("settings");
    expect(useUiStore.getState().activeSettingsSection).toBe("kernels");
    expect(useUiStore.getState().activeKernelEngineTab).toBe("chromium");
    unmount();

    // 2. Template with installed vs stale kernelVersion
    const validTpl: ProfileTemplate = {
      id: "tpl-valid-k",
      createdAt: 1_765_000_001,
      ...makeTemplateInput({
        name: "Valid Pinned Cr",
        engineType: "chromium",
        kernelVersion: "apostate-v0.5.1",
      }),
    };
    const staleTpl: ProfileTemplate = {
      id: "tpl-stale-k",
      createdAt: 1_765_000_002,
      ...makeTemplateInput({
        name: "Stale Pinned Cr",
        engineType: "chromium",
        kernelVersion: "apostate-v0.1.0-removed",
      }),
    };
    act(() => {
      useUiStore.setState((state) => ({
        quickCreateOpen: true,
        profileTablePrefs: {
          ...state.profileTablePrefs,
          templates: [validTpl, staleTpl],
        },
      }));
    });

    renderWithClient(
      <QuickCreateProfileModal
        proxies={[makeProxy({ id: "px-us", name: "US East" })]}
        groups={[makeGroup("grp-a", "Client A")]}
        activeKernelVersion={BASE_KERNEL.version}
        activeChromiumKernelVersion="apostate-v0.5.1"
      />
    );

    const validModal = await screen.findByTestId("quick-create-profile-modal");
    await user.click(
      within(validModal).getByTestId("quick-create-template-select")
    );
    await user.click(
      await screen.findByRole("option", { name: /Valid Pinned Cr/i })
    );
    await waitFor(() => {
      expect(api.listInstalledKernels).toHaveBeenCalled();
    });
    fireEvent.change(
      within(validModal).getByTestId("quick-create-name-input"),
      { target: { value: "Kept Kernel" } }
    );
    fireEvent.click(within(validModal).getByTestId("quick-create-submit"));
    await waitFor(() => {
      expect(createProfileSpy).toHaveBeenCalledTimes(1);
    });
    expect(createProfileSpy.mock.calls[0][0].kernel_version).toBe(
      "apostate-v0.5.1"
    );

    createProfileSpy.mockClear();
    act(() => {
      useUiStore.getState().openQuickCreateModal();
    });
    const staleModal = await screen.findByTestId("quick-create-profile-modal");
    await user.click(
      within(staleModal).getByTestId("quick-create-template-select")
    );
    await user.click(
      await screen.findByRole("option", { name: /Stale Pinned Cr/i })
    );
    fireEvent.change(
      within(staleModal).getByTestId("quick-create-name-input"),
      { target: { value: "Scrubbed Kernel" } }
    );
    fireEvent.click(within(staleModal).getByTestId("quick-create-submit"));
    await waitFor(() => {
      expect(createProfileSpy).toHaveBeenCalledTimes(1);
    });
    expect(createProfileSpy.mock.calls[0][0].kernel_version).toBeNull();
  });
});

// ============================================================================
// 5. BulkEditDialog
// ============================================================================
describe("5. BulkEditDialog", () => {
  const bulkProfiles = [
    makeProfile({ id: "p1", name: "One", notes: "Existing" }),
    makeProfile({ id: "p2", name: "Two", notes: "" }),
    makeProfile({ id: "p3", name: "Three", notes: "Keep" }),
  ];
  const groups = [makeGroup("grp-a", "Client A")];
  const tags = [makeTag("tag-1", "VIP").tag];
  const proxies = [makeProxy({ id: "px-1", name: "US Node" })];

  it("applies checked-only partial patch and blocks blank append (no trailing newline)", async () => {
    const { updateProfileSpy, assignProxySpy } = stubDefaultProfileApis();
    const onOpenChange = vi.fn();

    renderWithClient(
      <BulkEditDialog
        open
        onOpenChange={onOpenChange}
        profiles={bulkProfiles.slice(0, 2)}
        groups={groups}
        tags={tags}
        proxies={proxies}
      />
    );

    const submit = screen.getByTestId("bulk-edit-submit-btn");
    expect(submit).toBeDisabled();

    // Enable Notes in append mode with whitespace only -> stays disabled
    fireEvent.click(screen.getByTestId("bulk-edit-notes-toggle"));
    fireEvent.click(screen.getByTestId("bulk-edit-notes-mode-append"));
    expect(submit).toBeDisabled();

    fireEvent.change(screen.getByTestId("bulk-edit-notes-input"), {
      target: { value: "   " },
    });
    expect(submit).toBeDisabled();

    fireEvent.change(screen.getByTestId("bulk-edit-notes-input"), {
      target: { value: "Appended" },
    });
    expect(submit).not.toBeDisabled();
    fireEvent.click(submit);

    await waitFor(() => {
      expect(updateProfileSpy).toHaveBeenCalledTimes(2);
    });
    expect(updateProfileSpy).toHaveBeenNthCalledWith(1, "p1", {
      notes: "Existing\nAppended",
    });
    expect(updateProfileSpy).toHaveBeenNthCalledWith(2, "p2", {
      notes: "Appended",
    });
    expect(assignProxySpy).not.toHaveBeenCalled();
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("continues past partial failure, shows warning toast, and invalidates all caches", async () => {
    const detail = makeChromiumDetail();
    const updateSpy = vi
      .spyOn(api, "updateProfile")
      .mockResolvedValueOnce(detail)
      .mockRejectedValueOnce(new CfmAppError("INTERNAL_ERROR"))
      .mockResolvedValueOnce(detail);

    const queryClient = createTestQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries");
    const onOpenChange = vi.fn();

    renderWithClient(
      <BulkEditDialog
        open
        onOpenChange={onOpenChange}
        profiles={bulkProfiles}
        groups={groups}
        tags={tags}
        proxies={proxies}
      />,
      queryClient
    );

    fireEvent.click(screen.getByTestId("bulk-edit-group-toggle"));
    fireEvent.click(screen.getByTestId("bulk-edit-submit-btn"));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledTimes(3);
    });
    expect(updateSpy.mock.calls[0][0]).toBe("p1");
    expect(updateSpy.mock.calls[1][0]).toBe("p2");
    expect(updateSpy.mock.calls[2][0]).toBe("p3");

    const warnToast = useUiStore
      .getState()
      .toasts.find((toast) => toast.tone === "warning");
    expect(warnToast).toBeDefined();
    expect(warnToast?.message).toContain("2");
    expect(warnToast?.message).toContain("1");

    const invalidatedKeys = invalidateSpy.mock.calls.map(
      (call) => call[0]?.queryKey
    );
    expect(invalidatedKeys).toContainEqual(queryKeys.profilesAll);
    expect(invalidatedKeys).toContainEqual(queryKeys.groups);
    expect(invalidatedKeys).toContainEqual(queryKeys.tags);
    expect(invalidatedKeys).toContainEqual(queryKeys.proxies);
    expect(invalidatedKeys).toContainEqual(queryKeys.proxyUsageAll);
    expect(invalidatedKeys).toContainEqual(queryKeys.bootstrap);
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("enables kernel_version for homogeneous engines and disables for mixed engines", async () => {
    const user = userEvent.setup();
    const { updateProfileSpy } = stubDefaultProfileApis();
    const installedKernels: KernelRecord[] = [
      BASE_KERNEL,
      {
        ...BASE_KERNEL,
        version: "apostate-v0.5.1",
        firefox_major: 155,
        engine_kind: "chromium",
        dialect: "apostate",
        ubo_rel_path: null,
        is_active: true,
      },
      {
        ...BASE_KERNEL,
        version: "apostate-v0.5.0",
        firefox_major: 155,
        engine_kind: "chromium",
        dialect: "apostate",
        ubo_rel_path: null,
        is_active: false,
      },
    ];
    const crProfiles = [
      makeProfile({ id: "c1", name: "Cr One", engine_kind: "chromium" }),
      makeProfile({ id: "c2", name: "Cr Two", engine_kind: "chromium" }),
    ];
    const onOpenChange = vi.fn();

    const { rerender } = renderWithClient(
      <BulkEditDialog
        open
        onOpenChange={onOpenChange}
        profiles={crProfiles}
        groups={groups}
        tags={tags}
        proxies={proxies}
        installedKernels={installedKernels}
        activeKernelVersion={BASE_KERNEL.version}
        activeChromiumKernelVersion="apostate-v0.5.1"
      />
    );

    const kernelToggle = screen.getByTestId("bulk-edit-kernel-toggle");
    expect(kernelToggle).not.toBeDisabled();
    expect(
      screen.queryByTestId("bulk-edit-kernel-mixed-hint")
    ).not.toBeInTheDocument();

    fireEvent.click(kernelToggle);
    const selectTrigger = screen.getByTestId("bulk-edit-kernel-select");
    expect(selectTrigger).toHaveTextContent(
      "Follow default kernel (apostate-v0.5.1)"
    );
    await user.click(selectTrigger);
    expect(
      screen.queryByRole("option", { name: BASE_KERNEL.version })
    ).not.toBeInTheDocument();
    await user.click(
      await screen.findByRole("option", { name: "apostate-v0.5.0" })
    );

    fireEvent.click(screen.getByTestId("bulk-edit-submit-btn"));
    await waitFor(() => {
      expect(updateProfileSpy).toHaveBeenCalledTimes(2);
    });
    expect(updateProfileSpy).toHaveBeenNthCalledWith(1, "c1", {
      kernel_version: "apostate-v0.5.0",
    });
    expect(updateProfileSpy).toHaveBeenNthCalledWith(2, "c2", {
      kernel_version: "apostate-v0.5.0",
    });

    // Mixed Camoufox + Chromium selection disables kernel toggle with hint
    const qc = createTestQueryClient();
    rerender(
      <QueryClientProvider client={qc}>
        <TooltipProvider delayDuration={0}>
          <BulkEditDialog
            open
            onOpenChange={onOpenChange}
            profiles={[crProfiles[0], bulkProfiles[0]]}
            groups={groups}
            tags={tags}
            proxies={proxies}
            installedKernels={installedKernels}
            activeKernelVersion={BASE_KERNEL.version}
            activeChromiumKernelVersion="apostate-v0.5.1"
          />
          <ToastViewport />
        </TooltipProvider>
      </QueryClientProvider>
    );

    expect(screen.getByTestId("bulk-edit-kernel-toggle")).toBeDisabled();
    expect(
      screen.getByTestId("bulk-edit-kernel-mixed-hint")
    ).toBeInTheDocument();
  });
});

// ============================================================================
// 6. ProxyDistributionDialog
// ============================================================================
describe("6. ProxyDistributionDialog", () => {
  it("computes unique vs round_robin plans accurately", () => {
    const unique = computeProxyDistribution(
      ["p1", "p2", "p3"],
      ["px1", "px2"],
      "unique"
    );
    expect(unique).toEqual({
      pairs: [
        { profileId: "p1", proxyId: "px1" },
        { profileId: "p2", proxyId: "px2" },
      ],
      unpairedCount: 1,
      unusedProxyCount: 0,
    });

    const rr = computeProxyDistribution(
      ["p1", "p2", "p3"],
      ["px1", "px2"],
      "round_robin"
    );
    expect(rr).toEqual({
      pairs: [
        { profileId: "p1", proxyId: "px1" },
        { profileId: "p2", proxyId: "px2" },
        { profileId: "p3", proxyId: "px1" },
      ],
      unpairedCount: 0,
      unusedProxyCount: 0,
    });
  });

  it("uses unrouted/healthy defaults, preserves edits on refetch, prunes removed IDs, and reports errors", async () => {
    const p1 = makeProfile({ id: "p1", name: "Unrouted 1", proxy_id: null });
    const p2 = makeProfile({ id: "p2", name: "Unrouted 2", proxy_id: null });
    const p3 = makeProfile({ id: "p3", name: "Routed 3", proxy_id: "px-1" });
    const px1 = makeProxy({ id: "px-1", name: "Healthy 1", health_status: "ok" });
    const px2 = makeProxy({ id: "px-2", name: "Healthy 2", health_status: "warn" });
    const px3 = makeProxy({ id: "px-3", name: "Error 3", health_status: "error" });

    const detail = makeChromiumDetail();
    const assignSpy = vi
      .spyOn(api, "assignProfileProxy")
      .mockResolvedValueOnce({
        ...detail.profile,
        proxy_usage: null,
        is_reused: false,
      })
      .mockRejectedValueOnce(new CfmAppError("INTERNAL_ERROR"));

    const queryClient = createTestQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries");
    const onOpenChange = vi.fn();

    const { rerender } = renderWithClient(
      <ProxyDistributionDialog
        open
        onOpenChange={onOpenChange}
        profiles={[p1, p2, p3]}
        proxies={[px1, px2, px3]}
      />,
      queryClient
    );

    expect(screen.getByTestId("proxy-dist-profile-p1")).toBeChecked();
    expect(screen.getByTestId("proxy-dist-profile-p2")).toBeChecked();
    expect(screen.getByTestId("proxy-dist-profile-p3")).not.toBeChecked();
    expect(screen.getByTestId("proxy-dist-proxy-px-1")).toBeChecked();
    expect(screen.getByTestId("proxy-dist-proxy-px-2")).toBeChecked();
    expect(screen.getByTestId("proxy-dist-proxy-px-3")).not.toBeChecked();

    // User edits mode & checkboxes
    fireEvent.click(screen.getByTestId("proxy-dist-mode-round_robin"));
    fireEvent.click(screen.getByTestId("proxy-dist-profile-p3"));
    fireEvent.click(screen.getByTestId("proxy-dist-profile-p1"));

    // Background refetch with fresh cloned arrays must NOT reset mode or selections
    rerender(
      <QueryClientProvider client={queryClient}>
        <TooltipProvider delayDuration={0}>
          <ProxyDistributionDialog
            open
            onOpenChange={onOpenChange}
            profiles={[{ ...p1 }, { ...p2 }, { ...p3 }]}
            proxies={[{ ...px1 }, { ...px2 }, { ...px3 }]}
          />
          <ToastViewport />
        </TooltipProvider>
      </QueryClientProvider>
    );

    expect(screen.getByTestId("proxy-dist-mode-round_robin")).toHaveAttribute(
      "aria-checked",
      "true"
    );
    expect(screen.getByTestId("proxy-dist-profile-p1")).not.toBeChecked();
    expect(screen.getByTestId("proxy-dist-profile-p2")).toBeChecked();
    expect(screen.getByTestId("proxy-dist-profile-p3")).toBeChecked();

    // Remove p1 and px-2 (px-1 stays) -> only removed IDs pruned
    rerender(
      <QueryClientProvider client={queryClient}>
        <TooltipProvider delayDuration={0}>
          <ProxyDistributionDialog
            open
            onOpenChange={onOpenChange}
            profiles={[{ ...p2 }, { ...p3 }]}
            proxies={[{ ...px1 }]}
          />
          <ToastViewport />
        </TooltipProvider>
      </QueryClientProvider>
    );

    expect(screen.getByTestId("proxy-dist-profile-p2")).toBeChecked();
    expect(screen.getByTestId("proxy-dist-profile-p3")).toBeChecked();
    expect(screen.getByTestId("proxy-dist-paired-count")).toHaveTextContent("2");

    // Apply -> 1 succeeds, 1 rejects -> warning toast + cache invalidation
    fireEvent.click(screen.getByTestId("proxy-dist-apply-btn"));

    await waitFor(() => {
      expect(assignSpy).toHaveBeenCalledTimes(2);
    });
    expect(
      useUiStore.getState().toasts.some((toast) => toast.tone === "warning")
    ).toBe(true);
    const invalidatedKeys = invalidateSpy.mock.calls.map(
      (call) => call[0]?.queryKey
    );
    expect(invalidatedKeys).toContainEqual(queryKeys.profilesAll);
    expect(invalidatedKeys).toContainEqual(queryKeys.proxies);
    expect(invalidatedKeys).toContainEqual(queryKeys.proxyUsageAll);
    expect(invalidatedKeys).toContainEqual(queryKeys.bootstrap);
  });
});

// ============================================================================
// 7. ProxyExportDialog & downloadBlobFile
// ============================================================================
describe("7. ProxyExportDialog & downloadBlobFile", () => {
  const exportProxies = [
    makeProxy({
      id: "px-ipv6",
      name: "IPv6 Node",
      protocol: "socks5",
      host: "2001:db8::1",
      port: 1080,
      username: "user@corp:1",
      has_password: true,
    }),
    makeProxy({
      id: "px-v4",
      name: "IPv4 Node",
      protocol: "http",
      host: "203.0.113.8",
      port: 8080,
      username: null,
      has_password: true,
    }),
  ];

  it("formats password-free TXT (bracketed IPv6 + encoded username) and JSON", () => {
    const txt = formatProxiesForExport(exportProxies, "txt");
    expect(txt).toBe(
      "socks5://user%40corp%3A1@[2001:db8::1]:1080\nhttp://203.0.113.8:8080"
    );

    const parsed = JSON.parse(
      formatProxiesForExport(exportProxies, "json")
    ) as Array<Record<string, unknown>>;
    expect(parsed).toHaveLength(2);
    for (const item of parsed) {
      expect(item).not.toHaveProperty("password");
      expect(item).not.toHaveProperty("has_password");
    }
    expect(parsed[0].username).toBe("user@corp:1");
    expect(parsed[1]).not.toHaveProperty("username");
  });

  it("defers URL.revokeObjectURL on download, gates failure toast, and handles clipboard failure", async () => {
    const createUrlMock = vi.fn(() => "blob:onigiri-proxies");
    const revokeUrlMock = vi.fn();
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      writable: true,
      value: createUrlMock,
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      configurable: true,
      writable: true,
      value: revokeUrlMock,
    });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    renderWithClient(
      <ProxyExportDialog open onOpenChange={vi.fn()} proxies={exportProxies} />
    );

    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId("proxy-export-download-btn"));

    expect(createUrlMock).toHaveBeenCalledTimes(1);
    expect(revokeUrlMock).not.toHaveBeenCalled();
    expect(
      useUiStore
        .getState()
        .toasts.some(
          (toast) =>
            toast.tone === "success" && toast.message.includes("Exported 2")
        )
    ).toBe(true);

    vi.advanceTimersByTime(1000);
    expect(revokeUrlMock).toHaveBeenCalledWith("blob:onigiri-proxies");
    vi.useRealTimers();

    // Failure path when createObjectURL throws
    act(() => {
      useUiStore.setState({ toasts: [] });
    });
    createUrlMock.mockImplementationOnce(() => {
      throw new Error("blob unsupported");
    });
    fireEvent.click(screen.getByTestId("proxy-export-download-btn"));
    expect(
      useUiStore
        .getState()
        .toasts.some(
          (toast) =>
            toast.tone === "danger" &&
            toast.message === "Failed to download proxy export file."
        )
    ).toBe(true);
    expect(
      useUiStore
        .getState()
        .toasts.some((toast) => toast.message.includes("Exported"))
    ).toBe(false);

    // Clipboard failure path
    act(() => {
      useUiStore.setState({ toasts: [] });
    });
    mockedWriteClipboard.mockResolvedValueOnce(false);
    fireEvent.click(screen.getByTestId("proxy-export-copy-btn"));
    await waitFor(() => {
      expect(
        useUiStore
          .getState()
          .toasts.some(
            (toast) =>
              toast.tone === "danger" &&
              toast.message === "Failed to copy to clipboard."
          )
      ).toBe(true);
    });
    expect(
      useUiStore.getState().toasts.some((toast) => toast.message === "Copied")
    ).toBe(false);
  });
});

// ============================================================================
// 8. apiSnippets + Rust route parity + AgentsSettingsSection + ProfileDrawer CDP
// ============================================================================
describe("8. apiSnippets, Rust contract parity, AgentsSettingsSection & ProfileDrawer CDP", () => {
  it("matches every ONIGIRI_API_EXAMPLES route and DTO body field in Rust sources", () => {
    const serverSrc = fs.readFileSync(
      path.join(REPO_ROOT, "crates/cfm-api/src/server.rs"),
      "utf-8"
    );
    const dtoSrc = fs.readFileSync(
      path.join(REPO_ROOT, "crates/cfm-app/src/dto.rs"),
      "utf-8"
    );

    expect(ONIGIRI_API_EXAMPLES.length).toBe(5);

    for (const spec of ONIGIRI_API_EXAMPLES) {
      expect(spec.path.startsWith("/v1/")).toBe(true);
      expect(spec.path.startsWith("/api/v1/")).toBe(false);

      const segments = spec.path
        .slice(1)
        .split("/")
        .map((seg) =>
          seg === "PROFILE_ID"
            ? "[a-zA-Z_][a-zA-Z0-9_]*"
            : `"${seg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`
        );
      const armRe = new RegExp(
        `\\(Method::${spec.method},\\s*\\[${segments.join(",\\s*")}\\]\\)`
      );
      expect(
        serverSrc,
        `Missing Rust server.rs arm for ${spec.method} ${spec.path}`
      ).toMatch(armRe);
    }

    const extractStructBlock = (name: string): string => {
      const m = dtoSrc.match(
        new RegExp(`pub struct ${name}\\s*\\{[\\s\\S]*?\\n\\}`)
      );
      expect(m, `Struct ${name} not found in dto.rs`).not.toBeNull();
      return m?.[0] ?? "";
    };

    const launchSpec = ONIGIRI_API_EXAMPLES.find(
      (s) => s.id === "launchProfile"
    );
    const launchStruct = extractStructBlock("LaunchOptions");
    for (const field of Object.keys(launchSpec?.body ?? {})) {
      expect(launchStruct).toMatch(new RegExp(`pub ${field}:`));
    }

    const blindSpec = ONIGIRI_API_EXAMPLES.find((s) => s.id === "blindFill");
    const blindStruct = extractStructBlock("BlindFillAccountRequest");
    for (const field of Object.keys(blindSpec?.body ?? {})) {
      expect(blindStruct).toMatch(new RegExp(`pub ${field}:`));
    }
  });

  it("serializes Python literals recursively without mangling string values and POSIX-escapes curl tokens", () => {
    const customSpec: LocalApiSpec = {
      id: "blindFill",
      method: "POST",
      path: "/v1/profiles/PROFILE_ID/blind-fill",
      body: {
        textTrue: "true",
        textFalse: "false",
        textNull: "null",
        flagOn: true,
        flagOff: false,
        emptyVal: null,
        nested: ["true", false, null],
      },
    };

    const py = buildLocalApiSnippet(
      "python",
      customSpec,
      "http://127.0.0.1:47321",
      "tok_abc"
    );
    expect(py).toContain('"textTrue": "true"');
    expect(py).toContain('"textFalse": "false"');
    expect(py).toContain('"textNull": "null"');
    expect(py).toContain('"flagOn": True');
    expect(py).toContain('"flagOff": False');
    expect(py).toContain('"emptyVal": None');
    expect(py).toContain('"nested": ["true", False, None]');

    const trickyToken = "tok'en$HOME$(id)";
    const curl = buildLocalApiSnippet(
      "curl",
      ONIGIRI_API_EXAMPLES[0],
      "http://127.0.0.1:47321/",
      trickyToken
    );
    expect(curl).toContain(
      "-H 'Authorization: Bearer tok'\\''en$HOME$(id)'"
    );

    expect(buildCdpConnectSnippet("playwright", null)).toContain(
      "http://127.0.0.1:<CDP_PORT>"
    );
    expect(buildCdpConnectSnippet("puppeteer", null)).not.toContain("9222");
    expect(buildCdpConnectSnippet("playwright", 49222)).toContain(
      "http://127.0.0.1:49222"
    );
  });

  it("masks token in AgentsSettingsSection preview, copies full token, shows CDP note, and gates failure", async () => {
    const plaintext = "oni_ak_0000000090abcdef9876";
    vi.spyOn(api, "getLocalApiStatus").mockResolvedValue({
      enabled: true,
      configured_port: 47321,
      running: true,
      bound_port: 47321,
      base_url: "http://127.0.0.1:47321",
      active_key_count: 1,
      pending_takeover_count: 0,
      active_agent_profile_count: 0,
    });
    vi.spyOn(api, "listAgentKeys").mockResolvedValue([]);
    vi.spyOn(api, "listHumanTakeovers").mockResolvedValue([]);
    vi.spyOn(api, "listSecurityAuditLogs").mockResolvedValue([]);
    vi.spyOn(api, "listProfiles").mockResolvedValue([]);
    vi.spyOn(api, "createAgentKey").mockResolvedValue({
      key: {
        id: "ak-1",
        name: "Ops Bot",
        key_prefix: "oni_ak_00000000",
        scopes: ["profiles:read", "cdp:connect"],
        allowed_profile_ids: [],
        allowed_domains: [],
        rate_limit_rpm: 120,
        expires_at: null,
        revoked_at: null,
        last_used_at: null,
        created_at: 1_765_000_000,
        updated_at: 1_765_000_000,
      },
      plaintext_token: plaintext,
    });

    renderWithClient(<AgentsSettingsSection settings={makeSettings()} />);

    const block = await screen.findByTestId("settings-api-snippets-block");
    expect(
      within(block).queryByTestId("api-snippet-cdp-note")
    ).not.toBeInTheDocument();

    // Create a key so plaintext token is active in component state
    fireEvent.click(screen.getByTestId("create-agent-key-btn"));
    fireEvent.change(await screen.findByTestId("agent-key-name-input"), {
      target: { value: "Ops Bot" },
    });
    fireEvent.click(screen.getByTestId("agent-key-submit-btn"));
    await screen.findByTestId("created-agent-key-banner");

    const code = screen.getByTestId("api-snippet-code");
    expect(code.textContent).toContain(maskApiToken(plaintext));
    expect(code.textContent).not.toContain(plaintext);

    fireEvent.click(screen.getByTestId("api-snippet-copy-btn"));
    await waitFor(() => {
      expect(mockedWriteClipboard).toHaveBeenCalledWith(
        expect.stringContaining(plaintext)
      );
    });

    // Switch to getCdpEndpoint pill -> shows cdp:connect scope hint
    fireEvent.click(screen.getByTestId("api-snippet-spec-getCdpEndpoint"));
    expect(screen.getByTestId("api-snippet-cdp-note")).toBeInTheDocument();
    expect(screen.getByTestId("api-snippet-code").textContent).toContain(
      "/v1/profiles/PROFILE_ID/cdp"
    );

    // Clipboard failure shows danger toast
    act(() => {
      useUiStore.setState({ toasts: [] });
    });
    mockedWriteClipboard.mockResolvedValueOnce(false);
    fireEvent.click(screen.getByTestId("api-snippet-copy-btn"));
    await waitFor(() => {
      expect(
        useUiStore
          .getState()
          .toasts.some(
            (toast) =>
              toast.tone === "danger" &&
              toast.message === "Failed to copy to clipboard."
          )
      ).toBe(true);
    });
  });

  it("renders <CDP_PORT> placeholder when stopped (never 9222) and live port when running", async () => {
    const stoppedDetail = makeChromiumDetail({
      runtime_status: "idle",
      cdp_enabled: true,
      cdp_port: null,
      cdp_ws_url: null,
      profileOverrides: { id: "prof-cr-stop", name: "Stopped Chromium" },
    });
    const runningDetail = makeChromiumDetail({
      runtime_status: "running",
      cdp_enabled: true,
      cdp_port: 49222,
      cdp_ws_url: "ws://127.0.0.1:49222/devtools/browser/live",
      profileOverrides: { id: "prof-cr-live", name: "Live Chromium" },
    });

    stubDefaultProfileApis({ detail: stoppedDetail });
    vi.spyOn(api, "getProfileDetail").mockImplementation(async (id) =>
      id === "prof-cr-live" ? runningDetail : stoppedDetail
    );

    renderWithClient(<ProfileDrawer bootstrap={makeBootstrap()} />);

    act(() => {
      useUiStore.getState().openEditProfileDrawer("prof-cr-stop", "basic");
    });

    const stopAutoTab = await screen.findByTestId("drawer-tab-automation");
    fireEvent.mouseDown(stopAutoTab, { button: 0 });
    fireEvent.click(stopAutoTab);

    const stoppedCode = await screen.findByTestId("cdp-snippet-code");
    expect(stoppedCode.textContent).toContain("http://127.0.0.1:<CDP_PORT>");
    expect(stoppedCode.textContent).not.toContain("9222");
    expect(
      screen.getByTestId("cdp-snippet-placeholder-hint")
    ).toBeInTheDocument();

    act(() => {
      useUiStore.getState().openEditProfileDrawer("prof-cr-live", "basic");
    });

    const liveAutoTab = await screen.findByTestId("drawer-tab-automation");
    fireEvent.mouseDown(liveAutoTab, { button: 0 });
    fireEvent.click(liveAutoTab);

    await waitFor(() => {
      expect(screen.getByTestId("cdp-snippet-code").textContent).toContain(
        "http://127.0.0.1:49222"
      );
    });
    expect(
      screen.queryByTestId("cdp-snippet-placeholder-hint")
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("cdp-snippet-tool-puppeteer"));
    expect(screen.getByTestId("cdp-snippet-code").textContent).toContain(
      "puppeteer.connect"
    );

    act(() => {
      useUiStore.setState({ toasts: [] });
    });
    mockedWriteClipboard.mockResolvedValueOnce(false);
    fireEvent.click(screen.getByTestId("cdp-snippet-copy-btn"));
    await waitFor(() => {
      expect(
        useUiStore
          .getState()
          .toasts.some(
            (toast) =>
              toast.tone === "danger" &&
              toast.message === "Failed to copy to clipboard."
          )
      ).toBe(true);
    });
  });
});
