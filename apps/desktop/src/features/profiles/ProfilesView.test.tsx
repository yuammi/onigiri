import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  KernelOnboardingBanner,
  MissingKernelDialog,
} from "@/components/layout";
import { ToastViewport, TooltipProvider } from "@/components/ui";
import i18n from "@/i18n";
import type {
  AccountTotpEntry,
  AppBootstrap,
  DevicePresetSummary,
  ExtensionRecord,
  FingerprintPreflightPreview,
  GroupWithCount,
  KernelRecord,
  ProfileDetail,
  ProfileListItem,
  ProxyNode,
  TagWithCount,
} from "@/lib/api";
import { mayExitApp } from "@/lib/beforeAppExit";
import { CfmAppError } from "@/lib/errors";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";
import { ProfilesView } from "./ProfilesView";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      listProfiles: vi.fn(),
      getProfileDetail: vi.fn(),
      createProfile: vi.fn(),
      updateProfile: vi.fn(),
      cloneProfile: vi.fn(),
      moveProfileToTrash: vi.fn(),
      restoreTrashProfile: vi.fn(),
      launchProfile: vi.fn(),
      stopProfile: vi.fn(),
      shutdownAllRunningProfiles: vi.fn(),
      assignProfileProxy: vi.fn(),
      listProfileAccounts: vi.fn(),
      upsertProfileAccount: vi.fn(),
      deleteProfileAccount: vi.fn(),
      revealAccountSecretNotes: vi.fn(),
      getProfileTotpCodes: vi.fn(),
      parseOtpauthUri: vi.fn(),
      listDevicePresets: vi.fn(),
      previewFingerprintPreflight: vi.fn(),
      importProfileCookies: vi.fn(),
      exportProfileCookies: vi.fn(),
      exportProfileArchive: vi.fn(),
      importProfileArchive: vi.fn(),
      inspectProfileDiskUsage: vi.fn(),
      cleanProfileCache: vi.fn(),
      listGroups: vi.fn(),
      listTags: vi.fn(),
      listProxies: vi.fn(),
      upsertProxy: vi.fn(),
      checkProxy: vi.fn(),
      getProxyUsage: vi.fn(),
      listInstalledKernels: vi.fn(),
      listExtensions: vi.fn(),
      setProfileExtensions: vi.fn(),
      fetchRemoteKernels: vi.fn(),
      downloadKernel: vi.fn(),
      cancelKernelDownload: vi.fn(),
      importOfflineKernel: vi.fn(),
    },
  };
});

vi.mock("@/lib/platform", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/platform")>();
  return {
    ...actual,
    isTauriInvokeAvailable: vi.fn(() => false),
    hasTauriWindowMetadata: vi.fn(() => false),
    writeClipboardText: vi.fn(async () => true),
    pickOpenFile: vi.fn(async () => null),
    pickSaveFile: vi.fn(async () => null),
    pickDirectory: vi.fn(async () => null),
    openExternalUrl: vi.fn(async () => true),
    revealPathInFileManager: vi.fn(async () => false),
    closeCurrentWindow: vi.fn(async () => undefined),
  };
});

import { api } from "@/lib/api";
import { pickSaveFile, writeClipboardText } from "@/lib/platform";

const mockedApi = vi.mocked(api);
const mockedPickSaveFile = vi.mocked(pickSaveFile);
const mockedWriteClipboard = vi.mocked(writeClipboardText);

const SAMPLE_KERNEL: KernelRecord = {
  version: "v159.0-beta.43",
  firefox_major: 159,
  dir_rel_path: "kernels/camoufox-v159.0-beta.43",
  sha256: "abcdef0123456789",
  source: "github",
  ubo_rel_path: "addons/UBO",
  is_active: true,
  installed_at: 1730000000,
};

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
    data_root: "/tmp/cfm-test",
    vault_status: {
      mode: "seamless",
      unlocked: true,
      key_storage: "os_keyring",
      portable_unprotected: false,
      idle_lock_minutes: null,
    },
    active_kernel: SAMPLE_KERNEL,
    settings: {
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
    },
    geoip_status: {
      available: false,
      rel_path: null,
      file_size_bytes: null,
      database_type: null,
      build_epoch: null,
      ip_version: null,
    },
    counts: {
      profiles: 2,
      running_profiles: 1,
      trash_profiles: 0,
      groups: 1,
      tags: 1,
      proxies: 2,
      extensions: 1,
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

const SAMPLE_PROXIES: ProxyNode[] = [
  {
    id: "proxy-us-1",
    name: "US East Residential",
    protocol: "socks5",
    host: "198.51.100.4",
    port: 1080,
    username: "user1",
    has_password: true,
    last_exit_ip: "198.51.100.4",
    last_country: "US",
    last_city: "New York",
    last_timezone: "America/New_York",
    last_latitude: 40.71,
    last_longitude: -74.0,
    last_latency_ms: 42,
    health_status: "ok",
    last_checked_at: 1730000100,
    revision: 1,
    created_at: 1730000000,
    updated_at: 1730000100,
    deleted_at: null,
  },
  {
    id: "proxy-uk-2",
    name: "UK London Static",
    protocol: "http",
    host: "203.0.113.19",
    port: 8080,
    username: null,
    has_password: false,
    last_exit_ip: "203.0.113.19",
    last_country: "GB",
    last_city: "London",
    last_timezone: "Europe/London",
    last_latitude: 51.5,
    last_longitude: -0.12,
    last_latency_ms: 68,
    health_status: "warn",
    last_checked_at: 1730000100,
    revision: 1,
    created_at: 1730000000,
    updated_at: 1730000100,
    deleted_at: null,
  },
];

const SAMPLE_PROFILES: ProfileListItem[] = [
  {
    id: "prof-1",
    name: "Personal Gmail",
    group_id: "grp-1",
    proxy_id: "proxy-us-1",
    kernel_version: null,
    startup_urls: ["https://mail.google.com"],
    notes: "Primary workspace account",
    status_badge: "VIP",
    color: "#2563EB",
    ubo_enabled: true,
    launch_count: 14,
    last_used_at: 1730000500,
    revision: 2,
    created_at: 1730000000,
    updated_at: 1730000500,
    deleted_at: null,
    runtime_status: "running",
    preset_id: "win11-rtx3060-1080p",
    target_os: "windows",
    device_label: "Windows 11 · Desktop",
    gpu_summary: "RTX 3060",
    primary_email: "alex@gmail.com",
    has_totp: true,
    tag_ids: ["tag-1"],
  },
  {
    id: "prof-2",
    name: "Ads Manager #02",
    group_id: null,
    proxy_id: null,
    kernel_version: null,
    startup_urls: [],
    notes: "Secondary ad account",
    status_badge: null,
    color: null,
    ubo_enabled: true,
    launch_count: 3,
    last_used_at: 1730000200,
    revision: 1,
    created_at: 1730000000,
    updated_at: 1730000200,
    deleted_at: null,
    runtime_status: "idle",
    preset_id: "win11-rtx4060-1440p",
    target_os: "windows",
    device_label: "Windows 11 · Desktop",
    gpu_summary: "RTX 4060",
    primary_email: "ads02@gmail.com",
    has_totp: false,
    tag_ids: [],
  },
];

const SAMPLE_GROUPS: GroupWithCount[] = [
  {
    group: {
      id: "grp-1",
      name: "Google Ads",
      color: "#2563EB",
      sort_order: 0,
      revision: 1,
      created_at: 1730000000,
      updated_at: 1730000000,
      deleted_at: null,
    },
    profile_count: 1,
  },
];

const SAMPLE_TAGS: TagWithCount[] = [
  {
    tag: {
      id: "tag-1",
      name: "Primary",
      color: null,
      revision: 1,
      created_at: 1730000000,
      updated_at: 1730000000,
      deleted_at: null,
    },
    profile_count: 1,
  },
];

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
  {
    preset_id: "win11-rtx4060-1440p",
    target_os: "windows",
    os_version: "10.0",
    display_label: "Windows 11 Workstation (RTX 4060)",
    gpu_summary: "NVIDIA GeForce RTX 4060",
    cpu_cores: 12,
    memory_gb: 32,
    screen_width: 2560,
    screen_height: 1440,
    device_pixel_ratio: 1.25,
  },
];

const SAMPLE_EXTENSIONS: ExtensionRecord[] = [
  {
    id: "ext-1",
    addon_id: "metamask@example.org",
    name: "Wallet Helper",
    version: "1.4.2",
    icon_rel_path: null,
    dir_rel_path: "extensions/ext-1",
    enabled_by_default: true,
    revision: 1,
    created_at: 1730000000,
    updated_at: 1730000000,
    deleted_at: null,
  },
];

const SAMPLE_TOTP: AccountTotpEntry[] = [
  {
    account_id: "acc-1",
    profile_id: "prof-1",
    code: "482910",
    remaining_seconds: 18,
    period: 30,
  },
];

const SAMPLE_PROFILE_DETAIL: ProfileDetail = {
  profile: {
    id: "prof-1",
    name: "Personal Gmail",
    group_id: "grp-1",
    proxy_id: "proxy-us-1",
    kernel_version: null,
    startup_urls: ["https://mail.google.com"],
    notes: "Primary workspace account",
    status_badge: "VIP",
    color: "#2563EB",
    ubo_enabled: true,
    launch_count: 14,
    last_used_at: 1730000500,
    revision: 2,
    created_at: 1730000000,
    updated_at: 1730000500,
    deleted_at: null,
  },
  fingerprint: {
    profile_id: "prof-1",
    engine_type: "camoufox",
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
      auto_proxy_align: true,
      strict_proxy: null,
      timezone_override: null,
      locale_language_override: null,
      locale_region_override: null,
      geolocation_override: null,
      webrtc_ipv4_only: true,
    },
    custom_overrides: {},
    pinned_at: 1730000000,
    revision: 1,
    updated_at: 1730000000,
  },
  proxy: SAMPLE_PROXIES[0],
  tags: [SAMPLE_TAGS[0].tag],
  accounts: [
    {
      id: "acc-1",
      profile_id: "prof-1",
      service_label: "Google",
      username_or_email: "alex@gmail.com",
      has_secret_notes: true,
      has_totp: true,
      totp_digits: 6,
      totp_period: 30,
      totp_algorithm: "SHA1",
      revision: 1,
      created_at: 1730000000,
      updated_at: 1730000000,
    },
  ],
  extension_ids: ["ext-1"],
  runtime_status: "running",
};

const SAMPLE_PREVIEW: FingerprintPreflightPreview = {
  passed: false,
  can_force_ignore: true,
  diagnostics: [],
  blocking_errors: [],
  warnings: [],
  filtered_keys: [],
  resolved_network: {
    timezone: "America/New_York",
    latitude: 40.71,
    longitude: -74.0,
    accuracy: 10,
    locale_language: "en",
    locale_region: "US",
    locale_script: null,
    locale_all: "en-US",
    navigator_language: "en-US",
    accept_language: "en-US,en;q=0.9",
    webrtc_ipv4: "198.51.100.4",
    webrtc_ipv6: null,
    network_ipv4_only: true,
  },
  schema_source: "embedded_fallback",
};

function renderProfilesView(bootstrap: AppBootstrap = makeBootstrap()) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
      },
    },
  });

  const view = render(
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <ProfilesView bootstrap={bootstrap} />
        <ToastViewport />
      </TooltipProvider>
    </QueryClientProvider>
  );
  return { ...view, queryClient };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}

function selectTab(tab: HTMLElement) {
  fireEvent.mouseDown(tab, { button: 0 });
  fireEvent.click(tab);
}

async function openAccountDraft() {
  renderProfilesView();
  await screen.findByTestId("profile-row-prof-1");
  act(() => useUiStore.getState().openEditProfileDrawer("prof-1", "accounts"));
  const drawer = await screen.findByTestId("profile-drawer");
  fireEvent.click(await within(drawer).findByRole("button", { name: "Add Account" }));
  const editor = await within(drawer).findByTestId("account-editor-form");
  const service = within(editor).getByLabelText(/^Service/);
  fireEvent.change(service, { target: { value: "Example service" } });
  return { drawer, service, bar: within(drawer).getByTestId("profile-draft-save-bar") };
}

const accountPrompt = () => screen.findByRole("dialog", { name: "Save your account changes?" });

describe("ProfilesView & Profiles Feature Suite", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    window.localStorage.clear();
    await i18n.changeLanguage("en-US");

    useUiStore.setState({
      activeNav: "profiles",
      activeSettingsSection: "general",
      activeKernelEngineTab: "camoufox",
      profilesViewMode: "grid",
      flashingProfileIds: {},
      selectedGroupId: null,
      selectedTagId: null,
      selectedEngineKind: null,
      searchQuery: "",
      profileDrawer: {
        open: false,
        mode: "create",
        profileId: null,
        initialTab: "basic",
        focusField: null,
      },
      cookieModalProfileId: null,
      cookieModalProfileName: null,
      cloneModalProfileId: null,
      cloneModalProfileName: null,
      exportImportModal: {
        open: false,
        mode: "export",
        profileId: null,
        profileName: null,
      },
      quickCreateOpen: false,
      launchPreflight: null,
      missingKernelPrompt: null,
      kernelDownload: null,
      kernelDownloadEngine: null,
      liveStatuses: {},
      launchIssues: {},
      crashedProfile: null,
      toasts: [],
    });

    mockedApi.listProfiles.mockResolvedValue(SAMPLE_PROFILES);
    mockedApi.listProxies.mockResolvedValue(SAMPLE_PROXIES);
    mockedApi.listGroups.mockResolvedValue(SAMPLE_GROUPS);
    mockedApi.listTags.mockResolvedValue(SAMPLE_TAGS);
    mockedApi.getProfileTotpCodes.mockResolvedValue(SAMPLE_TOTP);
    mockedApi.listDevicePresets.mockResolvedValue(SAMPLE_PRESETS);
    mockedApi.listInstalledKernels.mockResolvedValue([SAMPLE_KERNEL]);
    mockedApi.listExtensions.mockResolvedValue(SAMPLE_EXTENSIONS);
    mockedApi.getProfileDetail.mockResolvedValue(SAMPLE_PROFILE_DETAIL);
    mockedApi.inspectProfileDiskUsage.mockResolvedValue({
      profile_id: "prof-1",
      engine_kind: "camoufox",
      state_bytes: 20_000_000,
      safe_cache_bytes: 8_000_000,
      total_bytes: 28_000_000,
      estimated_entries_with_cache: 1200,
      estimated_entries_without_cache: 350,
    });
    mockedApi.getProxyUsage.mockResolvedValue({
      proxy_id: "proxy-us-1",
      count: 1,
      profile_ids: ["prof-1"],
      profile_names: ["Personal Gmail"],
    });
    mockedApi.previewFingerprintPreflight.mockResolvedValue(SAMPLE_PREVIEW);
  });

  it("persists the group rail without losing the current filter or its accessible name", async () => {
    useUiStore.getState().setSidebarExpanded(true);
    renderProfilesView();
    const group = await screen.findByTestId("group-tab-grp-1");
    fireEvent.click(group);
    const fold = screen.getByTestId("profiles-group-toggle");
    fold.focus();
    fireEvent.click(fold);
    expect(fold).toHaveFocus();
    expect(fold).toHaveAttribute("aria-expanded", "false");
    expect(localStorage.getItem("cfm.sidebarExpanded")).toBe("false");
    expect(group).toHaveAccessibleName(/Google Ads/);
    expect(group).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(fold);
    expect(fold).toHaveAttribute("aria-expanded", "true");
    expect(localStorage.getItem("cfm.sidebarExpanded")).toBe("true");
  });

  it("renders glazed cards by default and toggles cleanly to airy list view", async () => {
    renderProfilesView();

    expect(await screen.findByTestId("profiles-card-grid")).toBeInTheDocument();
    const row1 = screen.getByTestId("profile-row-prof-1");
    const row2 = screen.getByTestId("profile-row-prof-2");

    // Card 1: runtime state and glaze remain independent of multi-selection.
    expect(row1.className).toContain("cfm-studio-card");
    expect(row1.style.getPropertyValue("--profile-glaze")).toBe("#2563EB");
    expect(row1).toHaveAttribute("data-running", "true");
    expect(within(row1).getByText("Running")).toBeInTheDocument();
    expect(within(row1).getByText("Personal Gmail")).toBeInTheDocument();
    expect(within(row1).getByText("198.51.100.4")).toBeInTheDocument();
    expect(within(row1).getByText(/42ms/)).toBeInTheDocument();
    expect(within(row1).getByText(/New York/)).toBeInTheDocument();
    expect(within(row1).getByText("Windows 11 · Desktop")).toBeInTheDocument();
    expect(
      within(row1).getByRole("button", { name: "Stop" })
    ).toBeInTheDocument();
    expect(row1).toHaveAttribute("data-status", "running");

    // Card 2: idle profile with direct proxy, no TOTP, and Open button
    expect(within(row2).getByText("Ads Manager #02")).toBeInTheDocument();
    expect(within(row2).getByText("Direct")).toBeInTheDocument();
    expect(within(row2).getByTitle("Direct (No proxy)")).toBeInTheDocument();
    expect(within(row2).queryByText("—")).toBeNull();
    expect(
      within(row2).getByRole("button", { name: "Open" })
    ).toBeInTheDocument();
    expect(row2).toHaveAttribute("data-status", "idle");

    // Toggle to Airy List table view -> shows primary email and table structure
    fireEvent.click(screen.getByTestId("profiles-layout-list"));
    const listRow1 = await screen.findByTestId("profile-row-prof-1");
    expect(listRow1.tagName).toBe("TR");
    expect(within(listRow1).getByText("alex@gmail.com")).toBeInTheDocument();

    // Clicking Stop invokes api.stopProfile
    mockedApi.stopProfile.mockResolvedValueOnce(undefined);
    fireEvent.click(within(listRow1).getByRole("button", { name: "Stop" }));
    await waitFor(() => {
      expect(mockedApi.stopProfile).toHaveBeenCalledWith("prof-1");
    });

    // Filtering displays the inline row counter once filtered query resolves
    fireEvent.change(screen.getByLabelText("Search"), {
      target: { value: "Personal" },
    });
    await waitFor(() => {
      expect(screen.getByTestId("profiles-row-count")).toHaveTextContent("2 of 2");
    });
  });

  it("copies unspaced 2FA TOTP digits on single click and pushes Copied toast", async () => {
    renderProfilesView();

    const totpBtn = await screen.findByTestId("totp-copy-button");
    expect(totpBtn).toHaveTextContent("482 910");
    expect(totpBtn).toHaveTextContent("18s");
    expect(totpBtn.textContent).toMatch(/\b\d{3}\s\d{3}\b/);
    expect(totpBtn.textContent).toMatch(/\b482 910\b/);
    expect(totpBtn.textContent).not.toContain("91018s");

    fireEvent.click(totpBtn);

    await waitFor(() => {
      expect(mockedWriteClipboard).toHaveBeenCalledWith("482910");
    });

    const toasts = useUiStore.getState().toasts;
    expect(toasts.some((item) => item.message === "Copied")).toBe(true);
    expect(await screen.findByText("Copied")).toBeInTheDocument();
  });

  it("QuickCreateProfileModal unifies two-layer progressive tabs with pinned footer, prefilled name, zero draft loss, and typeable batch stepper", async () => {
    mockedApi.createProfile.mockResolvedValue(SAMPLE_PROFILE_DETAIL);
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");

    // Click "+ New" -> opens top-anchored unified QuickCreateProfileModal with prefilled sequential name
    fireEvent.click(screen.getByRole("button", { name: "New" }));
    const modal = await screen.findByTestId("quick-create-profile-modal");
    expect(modal).toBeInTheDocument();
    expect(within(modal).getByTestId("quick-create-footer").className).toContain(
      "shrink-0"
    );
    const nameInput = within(modal).getByTestId("quick-create-name-input");
    expect(nameInput).toHaveValue("Profile 1");
    expect(
      screen.queryByTestId("quick-create-advanced-panel")
    ).not.toBeInTheDocument();
    expect(
      within(modal).queryByTestId("quick-create-open-full")
    ).not.toBeInTheDocument();

    // Type name before expanding -> expanding inline 3-tab panel preserves draft with 0 loss
    fireEvent.change(nameInput, { target: { value: "Shop" } });
    fireEvent.click(within(modal).getByTestId("quick-create-advanced-toggle"));
    const advPanel = await within(modal).findByTestId("quick-create-advanced-panel");
    expect(advPanel).toBeInTheDocument();
    expect(nameInput).toHaveValue("Shop");

    // Inline 3-Tab full editor: Basic -> Device & Fingerprint -> Extensions
    expect(within(modal).getByTestId("quick-create-tab-basic")).toHaveAttribute(
      "data-state",
      "active"
    );
    const qFpTab = within(modal).getByTestId("quick-create-tab-fingerprint");
    fireEvent.mouseDown(qFpTab, { button: 0 });
    fireEvent.click(qFpTab);
    expect(
      await within(modal).findByTestId("quick-create-preset-select")
    ).toBeInTheDocument();

    const qExtTab = within(modal).getByTestId("quick-create-tab-extensions");
    fireEvent.mouseDown(qExtTab, { button: 0 });
    fireEvent.click(qExtTab);
    expect(await within(modal).findByText("Wallet Helper")).toBeInTheDocument();

    // Typeable numeric batch stepper supports both direct typing and +/- buttons
    const stepperInput = within(modal).getByTestId("quick-create-batch-count");
    fireEvent.change(stepperInput, { target: { value: "3" } });
    expect(stepperInput).toHaveValue("3");
    fireEvent.click(
      within(modal).getByRole("button", { name: "Decrease profile count" })
    );
    expect(stepperInput).toHaveValue("2");

    fireEvent.click(within(modal).getByTestId("quick-create-submit"));

    await waitFor(() => {
      expect(mockedApi.createProfile).toHaveBeenCalledTimes(2);
    });
    expect(mockedApi.createProfile).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({ name: "Shop 1", target_os: "windows", preset_id: null })
    );
    expect(mockedApi.createProfile).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({ name: "Shop 2", target_os: "windows", preset_id: null })
    );

    // Direct 3-tab ProfileDrawer still renders Basic, Device presets (with @1x DPR fallback), and Extensions
    act(() => {
      useUiStore.getState().openCreateProfileDrawer();
    });
    const drawer = await screen.findByTestId("profile-drawer");
    expect(drawer).toBeInTheDocument();

    const basicTab = screen.getByTestId("drawer-tab-basic");
    expect(basicTab).toHaveAttribute("data-state", "active");
    expect(
      screen.queryByTestId("custom-overrides-textarea")
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("device-preset-list")).not.toBeInTheDocument();
    expect(screen.getByLabelText(/Profile Name/i)).toBeInTheDocument();

    const fpTab = screen.getByTestId("drawer-tab-fingerprint");
    fireEvent.mouseDown(fpTab, { button: 0 });
    fireEvent.click(fpTab);

    const presetList = await screen.findByTestId("device-preset-list");
    expect(
      within(presetList).getByText("Windows 11 Desktop (RTX 3060)")
    ).toBeInTheDocument();
    expect(within(presetList).getByText(/1920×1080 @1x/)).toBeInTheDocument();

    const extTab = screen.getByTestId("drawer-tab-extensions");
    fireEvent.mouseDown(extTab, { button: 0 });
    fireEvent.click(extTab);

    const uboSwitch = await screen.findByTestId("drawer-ubo-switch");
    expect(uboSwitch).toHaveAttribute("data-state", "checked");
    expect(screen.getByText("Wallet Helper")).toBeInTheDocument();
  });

  it("ProfileDrawer edit mode obeys Tri-State Patch semantics (sends ONLY changed fields)", async () => {
    mockedApi.updateProfile.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL);
    renderProfilesView();

    const row1 = await screen.findByTestId("profile-row-prof-1");
    fireEvent.click(within(row1).getByRole("button", { name: "Personal Gmail" }));

    const nameInput = await screen.findByDisplayValue("Personal Gmail");
    fireEvent.change(nameInput, { target: { value: "Personal Gmail Renamed" } });

    fireEvent.click(screen.getByRole("button", { name: /^Save all$/i }));

    await waitFor(() => {
      expect(mockedApi.updateProfile).toHaveBeenCalledTimes(1);
    });
    expect(mockedApi.updateProfile).toHaveBeenCalledWith("prof-1", {
      name: "Personal Gmail Renamed",
    });
    expect(mockedApi.setProfileExtensions).not.toHaveBeenCalled();
  });

  it("LaunchPreflightDialog shows Change Proxy, Retry, and Force Ignore, and Force Ignore calls launchProfile with force_ignore_warnings: true", async () => {
    mockedApi.launchProfile.mockRejectedValueOnce(
      new CfmAppError("TIMEZONE_MISMATCH", {
        profile_tz: "Europe/Berlin",
        proxy_tz: "America/New_York",
      })
    );

    renderProfilesView();
    const row2 = await screen.findByTestId("profile-row-prof-2");
    fireEvent.click(within(row2).getByRole("button", { name: "Open" }));

    const dialog = await screen.findByTestId("launch-preflight-dialog");
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByText(/Europe\/Berlin/)).toBeInTheDocument();
    expect(within(dialog).getByText(/America\/New_York/)).toBeInTheDocument();

    const changeProxyBtn = within(dialog).getByRole("button", {
      name: "Change Proxy",
    });
    const retryBtn = within(dialog).getByRole("button", { name: "Retry" });
    const forceIgnoreBtn = within(dialog).getByRole("button", {
      name: "Force Ignore",
    });
    expect(changeProxyBtn).toBeInTheDocument();
    expect(retryBtn).toBeInTheDocument();
    expect(forceIgnoreBtn).toBeInTheDocument();

    mockedApi.launchProfile.mockResolvedValueOnce({
      profile_id: "prof-2",
      pid: 4242,
      process_start_time: 1730001000,
      bridge_port: 12345,
      started_at: 1730001000,
      preflight: { passed: true, diagnostics: [], filtered_keys: [] },
      filtered_keys: [],
    });

    fireEvent.click(forceIgnoreBtn);

    await waitFor(() => {
      expect(mockedApi.launchProfile).toHaveBeenLastCalledWith("prof-2", {
        force_ignore_warnings: true,
      });
    });
  });

  it("ExportImportModal export mode has Encrypt checkbox checked by default", async () => {
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-2");

    useUiStore.getState().openExportModal("prof-2", "Ads Manager #02");

    const modal = await screen.findByTestId("export-archive-modal");
    const encryptCheckbox = within(modal).getByRole("checkbox", {
      name: /Encrypt archive with password/i,
    });
    expect(encryptCheckbox).toBeChecked();
  });

  it.each(["grid", "list"] as const)("never offers launch or stop for external windows in %s", async (view) => {
    useUiStore.setState({ profilesViewMode: view });
    mockedApi.listProfiles.mockResolvedValue([
      { ...SAMPLE_PROFILES[0]!, runtime_status: "external_running" },
    ]);
    renderProfilesView();
    const row = await screen.findByTestId("profile-row-prof-1");
    const label = within(row).getByTestId("external-running-prof-1");
    expect(label).toHaveAccessibleName(/close its window/i);
    expect(screen.queryByTestId("launch-btn-prof-1")).toBeNull();
    expect(screen.queryByTestId("stop-btn-prof-1")).toBeNull();
    expect(screen.queryByTestId("dock-stop-all")).toBeNull();
    fireEvent.doubleClick(row);
    fireEvent.keyDown(row, { key: "Enter", ctrlKey: true });
    fireEvent.keyDown(row, { key: "Delete" });
    expect(mockedApi.launchProfile).not.toHaveBeenCalled();
    expect(mockedApi.stopProfile).not.toHaveBeenCalled();
    expect(mockedApi.moveProfileToTrash).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("profile-select-prof-1"));
    expect(screen.queryByTestId("dock-batch-launch")).toBeNull();
    expect(screen.queryByTestId("dock-batch-stop")).toBeNull();
    fireEvent.contextMenu(row);
    const menu = await screen.findByTestId("profile-context-menu-prof-1");
    expect(within(menu).getByText("External")).toHaveAttribute("aria-disabled", "true");
  });

  it("CookieModal disables import and shows PROFILE_MUST_BE_IDLE_FOR_COOKIES warning when profile is running", async () => {
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");

    // prof-1 has runtime_status: "running"
    useUiStore.getState().openCookieModal("prof-1", "Personal Gmail");

    const modal = await screen.findByTestId("cookie-modal");
    const warning = within(modal).getByTestId("cookie-idle-warning");
    expect(warning).toHaveTextContent(/Personal Gmail/);
    expect(warning).toHaveTextContent(/Stop profile/i);

    const importBtn = within(modal).getByRole("button", {
      name: "Import Cookies",
    });
    expect(importBtn).toBeDisabled();
  });

  it("ProxyCapsulePopover opens, shows shared warning badge, and assigns proxy with reuse warning toast", async () => {
    mockedApi.assignProfileProxy.mockResolvedValueOnce({
      ...SAMPLE_PROFILES[1],
      proxy_id: "proxy-us-1",
      proxy_usage: {
        proxy_id: "proxy-us-1",
        count: 2,
        profile_ids: ["prof-1", "prof-2"],
        profile_names: ["Personal Gmail", "Ads Manager #02"],
      },
      is_reused: true,
    });

    renderProfilesView();
    await screen.findByTestId("profile-row-prof-2");

    const capsule = screen.getByTestId("proxy-capsule-prof-2");
    fireEvent.click(capsule);

    const popover = await screen.findByTestId("proxy-capsule-popover");
    expect(
      within(popover).getByText("US East Residential")
    ).toBeInTheDocument();
    // proxy-us-1 is already bound to prof-1 -> shows yellow "1 bound" badge
    expect(within(popover).getByText("1 bound")).toBeInTheDocument();

    fireEvent.click(within(popover).getByText("US East Residential"));

    await waitFor(() => {
      expect(mockedApi.assignProfileProxy).toHaveBeenCalledWith(
        "prof-2",
        "proxy-us-1"
      );
    });

    expect(
      await screen.findByText(/shared across 2 profiles/i)
    ).toBeInTheDocument();
  });

  it.each(["clear", "replace"])("drops revealed text immediately after a note %s, before refetch", async (kind) => {
    mockedApi.revealAccountSecretNotes.mockResolvedValueOnce("old sample note");
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");
    act(() => useUiStore.getState().openEditProfileDrawer("prof-1", "accounts"));
    const drawer = await screen.findByTestId("profile-drawer");
    fireEvent.click(await within(drawer).findByRole("button", { name: "Reveal" }));
    await within(drawer).findByText("old sample note");
    fireEvent.click(within(drawer).getByRole("button", { name: "Edit Account" }));
    const editor = within(drawer).getByTestId("account-editor-form");
    if (kind === "clear") {
      fireEvent.click(within(editor).getByLabelText("Clear saved secret notes"));
    } else {
      fireEvent.change(within(editor).getByLabelText("Encrypted Notes / Password"), {
        target: { value: "replacement sample note" },
      });
    }
    const updated = { ...SAMPLE_PROFILE_DETAIL.accounts[0]!, revision: 2, has_secret_notes: kind !== "clear" };
    const refresh = deferred<ProfileDetail>();
    mockedApi.getProfileDetail.mockReturnValueOnce(refresh.promise);
    mockedApi.upsertProfileAccount.mockResolvedValueOnce(updated);
    fireEvent.click(within(editor).getByRole("button", { name: "Save Account" }));
    await waitFor(() => expect(editor).not.toBeInTheDocument());
    expect(within(drawer).queryByText("old sample note")).not.toBeInTheDocument();
    expect(within(drawer).queryByRole("button", { name: "Copy" })).not.toBeInTheDocument();
    await act(async () => { refresh.resolve({ ...SAMPLE_PROFILE_DETAIL, accounts: [updated] }); });
    expect(within(drawer).queryByText("old sample note")).not.toBeInTheDocument();
    expect(within(drawer).queryByText("replacement sample note")).not.toBeInTheDocument();
  });

  it("ignores a pending note reveal after the same profile is closed and reopened", async () => {
    const previous = deferred<string>();
    const current = deferred<string>();
    mockedApi.revealAccountSecretNotes.mockReturnValueOnce(previous.promise).mockReturnValueOnce(current.promise);
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");
    const open = () => act(() => useUiStore.getState().openEditProfileDrawer("prof-1", "accounts"));
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Reveal" }));
    fireEvent.click(within(screen.getByTestId("profile-drawer")).getByRole("button", { name: "Close" }));
    open();
    const reveal = await screen.findByRole("button", { name: "Reveal" });
    expect(reveal).toBeEnabled();
    fireEvent.click(reveal);
    await act(async () => { previous.resolve("stale sample note"); });
    expect(screen.queryByText("stale sample note")).not.toBeInTheDocument();
    expect(reveal).toBeDisabled();
    await act(async () => { current.resolve("current sample note"); });
    expect(await screen.findByText("current sample note")).toBeInTheDocument();
  });

  it.each(["prof-2", "prof-1"])("keeps late preflight results out of a new editor session for %s", async (id) => {
    const previous = deferred<FingerprintPreflightPreview>();
    const current = deferred<FingerprintPreflightPreview>();
    mockedApi.previewFingerprintPreflight.mockReturnValueOnce(previous.promise).mockReturnValueOnce(current.promise);
    mockedApi.getProfileDetail.mockImplementation(async (profileId) => ({
      ...SAMPLE_PROFILE_DETAIL,
      profile: { ...SAMPLE_PROFILE_DETAIL.profile, id: profileId },
      fingerprint: { ...SAMPLE_PROFILE_DETAIL.fingerprint, profile_id: profileId },
      accounts: [],
    }));
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");
    act(() => useUiStore.getState().openEditProfileDrawer("prof-1", "fingerprint"));
    fireEvent.click(await screen.findByRole("button", { name: "Run Preflight Preview" }));
    fireEvent.click(within(screen.getByTestId("profile-drawer")).getByRole("button", { name: "Close" }));
    act(() => useUiStore.getState().openEditProfileDrawer(id, "fingerprint"));
    const run = await screen.findByRole("button", { name: "Run Preflight Preview" });
    expect(run).toBeEnabled();
    fireEvent.click(run);
    expect(mockedApi.previewFingerprintPreflight).toHaveBeenNthCalledWith(2, id);
    await act(async () => {
      if (id === "prof-2") previous.resolve({ ...SAMPLE_PREVIEW, passed: true, filtered_keys: ["only-in-A"] });
      else previous.reject(new CfmAppError("DATABASE_ERROR", {}));
    });
    expect(screen.queryByText(/only-in-A|Preflight passed|local database error/i)).not.toBeInTheDocument();
    expect(run).toBeDisabled();
    await act(async () => { current.resolve(SAMPLE_PREVIEW); });
    expect(await screen.findByText(/Preflight detected blocking issues/i)).toBeInTheDocument();
    expect(run).toBeEnabled();
  });

  it("ProfileDrawer Accounts sub-section parses otpauth:// URI and reveals encrypted notes", async () => {
    mockedApi.revealAccountSecretNotes.mockResolvedValueOnce(
      "backup-codes: 1122-3344"
    );
    mockedApi.parseOtpauthUri.mockResolvedValueOnce({
      label: "GitHub:dev@example.com",
      issuer: "GitHub",
      account_name: "dev@example.com",
      secret_base32: "JBSWY3DPEHPK3PXP",
      algorithm: "SHA256",
      digits: 8,
      period: 30,
    });

    renderProfilesView();
    const row1 = await screen.findByTestId("profile-row-prof-1");
    fireEvent.click(within(row1).getByRole("button", { name: "Personal Gmail" }));

    const drawer = await screen.findByTestId("profile-drawer");
    const accountsTab = within(drawer).getByTestId("drawer-tab-accounts");
    fireEvent.mouseDown(accountsTab, { button: 0 });
    fireEvent.click(accountsTab);
    const revealBtn = await within(drawer).findByRole("button", {
      name: /Reveal/i,
    });
    fireEvent.click(revealBtn);

    expect(
      await within(drawer).findByText("backup-codes: 1122-3344")
    ).toBeInTheDocument();
    expect(mockedApi.revealAccountSecretNotes).toHaveBeenCalledWith("acc-1");

    // Open Add Account form and parse otpauth:// URI
    fireEvent.click(
      within(drawer).getByRole("button", { name: /Add Account/i })
    );
    const otpInput = within(drawer).getByLabelText(/Paste otpauth:\/\//i);
    fireEvent.change(otpInput, {
      target: {
        value:
          "otpauth://totp/GitHub:dev@example.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8",
      },
    });
    fireEvent.click(
      within(drawer).getByRole("button", { name: /Parse URI/i })
    );

    await waitFor(() => {
      expect(mockedApi.parseOtpauthUri).toHaveBeenCalledTimes(1);
    });
    expect(within(drawer).getByDisplayValue("JBSWY3DPEHPK3PXP")).toBeInTheDocument();
    expect(within(drawer).getByDisplayValue("GitHub")).toBeInTheDocument();
  });

  it("ExportImportModal import mode handles ARCHIVE_PASSWORD_REQUIRED and focuses password input", async () => {
    mockedApi.importProfileArchive.mockRejectedValueOnce(
      new CfmAppError("ARCHIVE_PASSWORD_REQUIRED")
    );

    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");

    fireEvent.click(screen.getByRole("button", { name: "Import profile (.onp)" }));
    const modal = await screen.findByTestId("import-archive-modal");

    const pathInput = within(modal).getByLabelText(/Archive File Path/i);
    fireEvent.change(pathInput, { target: { value: "/tmp/backup.onp" } });

    fireEvent.click(
      within(modal).getByRole("button", { name: /Import Archive/i })
    );

    expect(
      await within(modal).findByText(/archive is encrypted/i)
    ).toBeInTheDocument();
  });

  it("CloneProfileDialog displays distinct hardware note and disables Copy cookies while source is running", async () => {
    mockedApi.cloneProfile.mockResolvedValueOnce({
      ...SAMPLE_PROFILE_DETAIL,
      profile: {
        ...SAMPLE_PROFILE_DETAIL.profile,
        id: "prof-3",
        name: "Personal Gmail (Copy)",
      },
    });

    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");

    useUiStore.getState().openCloneModal("prof-1", "Personal Gmail");
    const dialog = await screen.findByTestId("clone-profile-dialog");

    expect(
      within(dialog).getByText(/new device fingerprint/i)
    ).toBeInTheDocument();
    const copyCookiesCheckbox = within(dialog).getByRole("checkbox", {
      name: /Copy cookies/i,
    });
    expect(copyCookiesCheckbox).toBeDisabled();

    fireEvent.click(
      within(dialog).getByRole("button", { name: "Clone Profile" })
    );

    await waitFor(() => {
      expect(mockedApi.cloneProfile).toHaveBeenCalledWith("prof-1", {
        new_name: "Personal Gmail (Copy)",
        copy_proxy: false,
        copy_extensions: true,
        copy_cookies: false,
        copy_tags: true,
      });
    });
  });

  it("does not query live TOTP codes when vault is locked", async () => {
    const lockedBootstrap = makeBootstrap({
      vault_status: {
        mode: "master_password",
        unlocked: false,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
    });

    renderProfilesView(lockedBootstrap);
    await screen.findByTestId("profile-row-prof-1");

    expect(mockedApi.getProfileTotpCodes).not.toHaveBeenCalled();
  });

  it("CookieModal Save File triggers browser blob download directly without pickSaveFile and gates success toast", async () => {
    mockedApi.exportProfileCookies.mockResolvedValueOnce(
      '[{"name":"sid","value":"abc","domain":".example.com"}]'
    );

    const createObjectUrlSpy = vi
      .spyOn(URL, "createObjectURL")
      .mockReturnValueOnce("blob:mock-cookie-url")
      .mockImplementationOnce(() => {
        throw new Error("blob unavailable");
      });
    const revokeObjectUrlSpy = vi
      .spyOn(URL, "revokeObjectURL")
      .mockImplementation(() => {});
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});

    try {
      renderProfilesView();
      await screen.findByTestId("profile-row-prof-2");

      // prof-2 is idle
      useUiStore.getState().openCookieModal("prof-2", "Ads Manager #02");
      const modal = await screen.findByTestId("cookie-modal");

      const exportTab = within(modal).getByRole("tab", { name: "Export" });
      fireEvent.mouseDown(exportTab, { button: 0 });
      fireEvent.click(exportTab);

      fireEvent.click(
        within(modal).getByRole("button", { name: "Export Cookies" })
      );
      const saveBtn = await within(modal).findByRole("button", {
        name: "Save File",
      });

      // 1. Successful blob download -> shows toast and never invokes pickSaveFile
      fireEvent.click(saveBtn);
      expect(mockedPickSaveFile).not.toHaveBeenCalled();
      expect(createObjectUrlSpy).toHaveBeenCalledTimes(1);
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(
        useUiStore
          .getState()
          .toasts.some((toast) => toast.message === "Saved cookies to file.")
      ).toBe(true);

      // 2. Failed blob download -> suppresses savedFileToast
      useUiStore.getState().clearToasts();
      fireEvent.click(saveBtn);
      expect(createObjectUrlSpy).toHaveBeenCalledTimes(2);
      expect(
        useUiStore
          .getState()
          .toasts.some((toast) => toast.message === "Saved cookies to file.")
      ).toBe(false);
    } finally {
      createObjectUrlSpy.mockRestore();
      revokeObjectUrlSpy.mockRestore();
      anchorClickSpy.mockRestore();
    }
  });

  it("isolates cookie requests by modal session and format and blocks closing while busy", async () => {
    const oldRequest = deferred<string>();
    const newRequest = deferred<string>();
    mockedApi.exportProfileCookies.mockReturnValueOnce(oldRequest.promise).mockReturnValueOnce(newRequest.promise);
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-2");
    act(() => useUiStore.getState().openCookieModal("prof-2", "First"));
    const first = await screen.findByTestId("cookie-modal");
    selectTab(within(first).getByRole("tab", { name: "Export" }));
    fireEvent.click(within(first).getByRole("button", { name: "Export Cookies" }));
    const closeButtons = within(first).getAllByRole("button", { name: "Close" });
    expect(closeButtons.some((btn) => btn.hasAttribute("disabled"))).toBe(true);
    for (const btn of closeButtons) fireEvent.click(btn);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(useUiStore.getState().cookieModalProfileId).toBe("prof-2");
    expect(within(first).getByRole("tab", { name: "Import" })).toBeDisabled();
    expect(within(first).getByRole("radio", { name: /Netscape/ })).toBeDisabled();

    // Simulate programmatic reselection before the native operation completes.
    act(() => {
      useUiStore.getState().setProfileLiveStatus("prof-1", "idle");
      useUiStore.getState().openCookieModal("prof-1", "Second");
    });
    const second = await screen.findByRole("dialog", { name: /Second/ });
    selectTab(within(second).getByRole("tab", { name: "Export" }));
    fireEvent.click(within(second).getByRole("radio", { name: /Netscape/ }));
    fireEvent.click(within(second).getByRole("button", { name: "Export Cookies" }));
    await act(async () => { oldRequest.resolve("stale fixture A"); });
    expect(within(second).queryByDisplayValue("stale fixture A")).not.toBeInTheDocument();
    expect(within(second).queryByRole("button", { name: "Save File" })).not.toBeInTheDocument();
    expect(within(second).getByRole("button", { name: "Export Cookies" })).toBeDisabled();
    await act(async () => { newRequest.resolve("fresh fixture B"); });
    expect(await within(second).findByDisplayValue("fresh fixture B")).toBeInTheDocument();
    expect(mockedApi.exportProfileCookies).toHaveBeenLastCalledWith("prof-1", "netscape");
    fireEvent.click(within(second).getByRole("radio", { name: "JSON" }));
    expect(within(second).queryByDisplayValue("fresh fixture B")).not.toBeInTheDocument();
    expect(within(second).queryByRole("button", { name: "Save File" })).not.toBeInTheDocument();
  });

  it("blocks close and export while importing, and drops a previous session's import statistics", async () => {
    const oldImport = deferred<Awaited<ReturnType<typeof api.importProfileCookies>>>();
    mockedApi.importProfileCookies.mockReturnValueOnce(oldImport.promise);
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-2");
    act(() => useUiStore.getState().openCookieModal("prof-2", "First"));
    const first = await screen.findByTestId("cookie-modal");
    fireEvent.change(within(first).getByRole("textbox"), { target: { value: "[]" } });
    fireEvent.click(within(first).getByRole("button", { name: "Import Cookies" }));
    expect(mockedApi.importProfileCookies).toHaveBeenCalledWith("prof-2", "json", "merge", "[]");
    expect(within(first).getByRole("tab", { name: "Export" })).toBeDisabled();
    for (const btn of within(first).getAllByRole("button", { name: "Close" })) fireEvent.click(btn);
    expect(useUiStore.getState().cookieModalProfileId).toBe("prof-2");
    act(() => useUiStore.getState().openCookieModal("prof-1", "Second"));
    const second = await screen.findByRole("dialog", { name: /Second/ });
    await act(async () => { oldImport.resolve({ added: 2, updated: 0, skipped: 0 }); });
    expect(within(second).queryByTestId("cookie-import-stats")).not.toBeInTheDocument();
    expect(within(second).getByRole("textbox")).toHaveValue("");
  });

  it("ProfileDrawer clears selectedPresetId when switching Target OS or returning to Auto Real Device", async () => {
    mockedApi.createProfile.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL);
    mockedApi.listDevicePresets.mockImplementation(async (os) => {
      if (os === "macos") {
        return [
          {
            preset_id: "macos-m3-retina",
            target_os: "macos",
            os_version: "14.5",
            display_label: "macOS Sonoma (Apple M3)",
            gpu_summary: "Apple M3",
            cpu_cores: 8,
            memory_gb: 16,
            screen_width: 1440,
            screen_height: 900,
            device_pixel_ratio: 2,
          },
        ];
      }
      return SAMPLE_PRESETS;
    });

    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");

    // Open ProfileDrawer directly in Create mode and fill name
    act(() => {
      useUiStore.getState().openCreateProfileDrawer();
    });
    const drawer = await screen.findByTestId("profile-drawer");
    fireEvent.change(within(drawer).getByLabelText(/Profile Name/i), {
      target: { value: "Mac Fresh Profile" },
    });

    // Switch to Tab 2 and pick a Windows preset
    const fpTab = screen.getByTestId("drawer-tab-fingerprint");
    fireEvent.mouseDown(fpTab, { button: 0 });
    fireEvent.click(fpTab);

    const winPresetBtn = await within(drawer).findByRole("button", {
      name: /Windows 11 Desktop \(RTX 3060\)/i,
    });
    fireEvent.click(winPresetBtn);
    expect(winPresetBtn).toHaveAttribute("aria-pressed", "true");

    // Clicking Auto Real Device clears visual preset selection in Create mode
    fireEvent.click(
      within(drawer).getByRole("radio", { name: "Auto Real Device" })
    );
    expect(winPresetBtn).toHaveAttribute("aria-pressed", "false");

    // Re-pick Windows preset, then switch Target OS to macOS -> stale Windows preset must be cleared!
    fireEvent.click(winPresetBtn);
    expect(winPresetBtn).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(within(drawer).getByRole("radio", { name: "macOS" }));
    await within(drawer).findByText("macOS Sonoma (Apple M3)");

    // Submit Create without picking a macOS preset -> must submit target_os: "macos", preset_id: null
    fireEvent.click(within(drawer).getByRole("button", { name: "Create" }));
    await waitFor(() => {
      expect(mockedApi.createProfile).toHaveBeenCalledTimes(1);
    });
    expect(mockedApi.createProfile).toHaveBeenCalledWith(
      expect.objectContaining({
        name: "Mac Fresh Profile",
        target_os: "macos",
        preset_id: null,
      })
    );
  });

  it("supports soft-delete Undo toast, batch multi-select floating dock with Esc clear, and inline F2 rename", async () => {
    mockedApi.moveProfileToTrash.mockResolvedValueOnce(undefined);
    mockedApi.restoreTrashProfile.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL.profile);
    mockedApi.updateProfile.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL);

    renderProfilesView();
    const row2 = await screen.findByTestId("profile-row-prof-2");

    // 1. Batch multi-select opens floating dock and Escape clears selection
    fireEvent.click(screen.getByTestId("profile-select-prof-1"));
    fireEvent.click(screen.getByTestId("profile-select-prof-2"));
    const dock = await screen.findByTestId("profiles-floating-dock");
    expect(dock).toHaveTextContent("2 selected");

    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("profiles-floating-dock")).not.toBeInTheDocument();
    });

    // 2. Inline F2 rename commits updated name via updateProfile
    fireEvent.keyDown(row2, { key: "F2" });
    const renameInput = await screen.findByTestId("profile-inline-rename-prof-2");
    fireEvent.change(renameInput, { target: { value: "Renamed Ad Account" } });
    fireEvent.keyDown(renameInput, { key: "Enter" });
    await waitFor(() => {
      expect(mockedApi.updateProfile).toHaveBeenCalledWith(
        "prof-2",
        expect.objectContaining({ name: "Renamed Ad Account" })
      );
    });

    // 3. Soft-delete via Delete key pushes Undo toast calling restoreTrashProfile
    fireEvent.keyDown(row2, { key: "Delete" });
    await waitFor(() => {
      expect(mockedApi.moveProfileToTrash).toHaveBeenCalledWith("prof-2");
    });
    const undoBtn = await screen.findByTestId("toast-action-btn");
    fireEvent.click(undoBtn);
    await waitFor(() => {
      expect(mockedApi.restoreTrashProfile).toHaveBeenCalledWith("prof-2");
    });
  });

  it("ProfileDrawer DraftSaveBar tracks unsaved changes, discards draft, and confirms before leaving dirty", async () => {
    renderProfilesView();
    const row1 = await screen.findByTestId("profile-row-prof-1");
    fireEvent.click(within(row1).getByRole("button", { name: "Personal Gmail" }));

    const nameInput = await screen.findByDisplayValue("Personal Gmail");
    const saveBar = screen.getByTestId("profile-draft-save-bar");
    expect(saveBar).not.toHaveAttribute("data-dirty", "true");

    // Editing marks DraftSaveBar dirty; Discard restores baseline
    fireEvent.change(nameInput, { target: { value: "Dirty Draft" } });
    expect(saveBar).toHaveAttribute("data-dirty", "true");
    fireEvent.click(screen.getByTestId("profile-draft-discard-btn"));
    expect(nameInput).toHaveValue("Personal Gmail");
    expect(saveBar).not.toHaveAttribute("data-dirty", "true");

    // Attempting to cancel while dirty opens confirmation dialog instead of closing silently
    fireEvent.change(nameInput, { target: { value: "Unsaved Name" } });
    fireEvent.click(within(saveBar).getByRole("button", { name: "Cancel" }));
    const leaveTitle = await screen.findByText("Discard unsaved changes?");
    expect(leaveTitle).toBeInTheDocument();
    expect(screen.getByTestId("profile-drawer")).toBeInTheDocument();

    const leaveDialog = leaveTitle.closest('[role="alertdialog"], [role="dialog"]') as HTMLElement;
    fireEvent.click(within(leaveDialog).getByRole("button", { name: "Discard" }));
    await waitFor(() => {
      expect(screen.queryByTestId("profile-drawer")).not.toBeInTheDocument();
    });
  });

  it("Save All retains both drafts when the account write fails and closes after a successful retry", async () => {
    const { drawer, bar } = await openAccountDraft();
    selectTab(within(drawer).getByTestId("drawer-tab-basic"));
    const name = await within(drawer).findByDisplayValue("Personal Gmail");
    fireEvent.change(name, { target: { value: "Renamed" } });
    mockedApi.upsertProfileAccount.mockRejectedValueOnce(new CfmAppError("DATABASE_ERROR", {}));
    fireEvent.click(within(bar).getByRole("button", { name: /^Save all$/i }));
    const editor = await within(drawer).findByTestId("account-editor-form");
    expect(await within(drawer).findByTestId("profile-save-error")).toHaveTextContent(/local database error/i);
    expect(within(editor).getByLabelText(/^Service/)).toHaveValue("Example service");
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
    expect(useUiStore.getState().toasts.some((item) => item.tone === "success")).toBe(false);

    const write = deferred<Awaited<ReturnType<typeof api.upsertProfileAccount>>>();
    mockedApi.upsertProfileAccount.mockReturnValueOnce(write.promise);
    fireEvent.click(within(bar).getByRole("button", { name: /^Save all$/i }));
    expect(screen.queryByRole("dialog", { name: "Save your account changes?" })).not.toBeInTheDocument();
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
    expect(drawer).toBeInTheDocument();
    await act(async () => { write.resolve(SAMPLE_PROFILE_DETAIL.accounts[0]!); });
    await waitFor(() => expect(screen.queryByTestId("profile-drawer")).not.toBeInTheDocument());
    expect(mockedApi.upsertProfileAccount).toHaveBeenCalledTimes(2);
    expect(mockedApi.updateProfile).toHaveBeenCalledWith("prof-1", { name: "Renamed" });
    expect(mockedApi.updateProfile).toHaveBeenCalledTimes(1);
  });

  it("keeps a name draft across a detail refresh without reverting newer unrelated fields", async () => {
    const { queryClient } = renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");
    act(() => useUiStore.getState().openEditProfileDrawer("prof-1", "basic"));
    const drawer = await screen.findByTestId("profile-drawer");
    const name = await within(drawer).findByDisplayValue("Personal Gmail");
    fireEvent.change(name, { target: { value: "Draft name after refresh" } });

    const incoming = {
      ...SAMPLE_PROFILE_DETAIL,
      profile: { ...SAMPLE_PROFILE_DETAIL.profile, notes: "Newer notes from another view", revision: 2 },
    };
    act(() => { queryClient.setQueryData(queryKeys.profileDetail("prof-1"), incoming); });
    expect(name).toHaveValue("Draft name after refresh");
    expect(within(drawer).getByTestId("profile-draft-save-bar")).toHaveAttribute("data-dirty", "true");

    mockedApi.updateProfile.mockResolvedValueOnce({ ...incoming, profile: { ...incoming.profile, name: "Draft name after refresh" } });
    fireEvent.click(within(drawer).getByRole("button", { name: /^Save all$/i }));
    await waitFor(() => expect(drawer).not.toBeInTheDocument());
    expect(mockedApi.updateProfile).toHaveBeenCalledExactlyOnceWith("prof-1", { name: "Draft name after refresh" });
  });

  it("does not write or ask to discard a saved account when changing tabs then closing", async () => {
    const { drawer, bar } = await openAccountDraft();
    mockedApi.upsertProfileAccount.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL.accounts[0]!);
    const inlineEditor = within(drawer).getByTestId("account-editor-form");
    fireEvent.click(within(inlineEditor).getByRole("button", { name: /^Save account$/i }));
    await waitFor(() => expect(inlineEditor).not.toBeInTheDocument());
    expect(bar).not.toHaveAttribute("data-dirty", "true");
    selectTab(within(drawer).getByTestId("drawer-tab-basic"));
    selectTab(within(drawer).getByTestId("drawer-tab-accounts"));
    fireEvent.click(within(drawer).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(drawer).not.toBeInTheDocument());
    expect(mockedApi.upsertProfileAccount).toHaveBeenCalledTimes(1);
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog", { name: "Save your account changes?" })).not.toBeInTheDocument();
  });

  it("routes an invalid account to its required service field without writing either draft", async () => {
    const { drawer, service, bar } = await openAccountDraft();
    fireEvent.change(service, { target: { value: "" } });
    fireEvent.change(within(drawer).getByLabelText("Email / Username"), { target: { value: "someone@example.test" } });
    selectTab(within(drawer).getByTestId("drawer-tab-basic"));
    const profileName = await within(drawer).findByDisplayValue("Personal Gmail");
    fireEvent.change(profileName, { target: { value: "An edited name" } });

    fireEvent.click(within(bar).getByRole("button", { name: /^Save all$/i }));
    const serviceField = await within(drawer).findByLabelText(/^Service/);
    await waitFor(() => expect(serviceField).toHaveFocus());
    expect(serviceField).toHaveAttribute("aria-invalid", "true");
    expect(mockedApi.upsertProfileAccount).not.toHaveBeenCalled();
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
    expect(bar).toHaveAttribute("data-dirty", "true");
  });

  it("waits for a pending account refresh and refuses to overwrite a newer revision", async () => {
    const { queryClient } = renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");
    act(() => useUiStore.getState().openEditProfileDrawer("prof-1", "accounts"));
    const drawer = await screen.findByTestId("profile-drawer");
    fireEvent.click(await within(drawer).findByRole("button", { name: "Edit Account" }));
    const editor = within(drawer).getByTestId("account-editor-form");
    const service = within(editor).getByLabelText(/^Service/);
    fireEvent.change(service, { target: { value: "Local draft" } });
    const refresh = deferred<ProfileDetail>();
    mockedApi.getProfileDetail.mockReturnValueOnce(refresh.promise);
    act(() => { void queryClient.invalidateQueries({ queryKey: queryKeys.profileDetail("prof-1") }); });
    fireEvent.click(within(editor).getByRole("button", { name: "Save Account" }));
    expect(mockedApi.upsertProfileAccount).not.toHaveBeenCalled();
    await act(async () => { refresh.resolve({
      ...SAMPLE_PROFILE_DETAIL,
      accounts: [{ ...SAMPLE_PROFILE_DETAIL.accounts[0]!, revision: 2 }],
    }); });
    expect(await within(drawer).findByTestId("profile-save-error")).toHaveTextContent(/changed or removed elsewhere/i);
    expect(service).toHaveValue("Local draft");
    expect(mockedApi.upsertProfileAccount).not.toHaveBeenCalled();
  });

  it("rechecks a failed detail refresh before retrying the profile part of Save All", async () => {
    const { drawer, bar } = await openAccountDraft();
    selectTab(within(drawer).getByTestId("drawer-tab-basic"));
    const input = await within(drawer).findByDisplayValue("Personal Gmail");
    fireEvent.change(input, { target: { value: "Draft name" } });
    mockedApi.upsertProfileAccount.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL.accounts[0]!);
    mockedApi.getProfileDetail.mockRejectedValueOnce(new CfmAppError("DATABASE_ERROR", {}));
    const save = within(bar).getByRole("button", { name: /^Save all$/i });
    fireEvent.click(save);
    await within(drawer).findByText(/local database error/i);
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
    mockedApi.getProfileDetail.mockResolvedValueOnce({
      ...SAMPLE_PROFILE_DETAIL,
      profile: { ...SAMPLE_PROFILE_DETAIL.profile, name: "Another edit", revision: 3 },
    });
    fireEvent.click(save);
    await within(drawer).findByText(/also changed elsewhere/i);
    expect(input).toHaveValue("Draft name");
    expect(mockedApi.upsertProfileAccount).toHaveBeenCalledTimes(1);
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
  });

  it("retains the profile draft when Save All saves the account but the profile write fails", async () => {
    const { drawer, bar } = await openAccountDraft();
    selectTab(within(drawer).getByTestId("drawer-tab-basic"));
    const input = await within(drawer).findByDisplayValue("Personal Gmail");
    fireEvent.change(input, { target: { value: "Draft name" } });
    mockedApi.upsertProfileAccount.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL.accounts[0]!);
    mockedApi.updateProfile.mockRejectedValueOnce(new CfmAppError("DATABASE_ERROR", {}));
    mockedApi.updateProfile.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL);

    const save = within(bar).getByRole("button", { name: /^Save all$/i });
    fireEvent.click(save);
    await within(drawer).findByText(/local database error/i);
    expect(input).toHaveValue("Draft name");
    expect(mockedApi.upsertProfileAccount).toHaveBeenCalledTimes(1);
    expect(mockedApi.updateProfile).toHaveBeenCalledTimes(1);
    expect(useUiStore.getState().toasts.some((item) => item.tone === "success")).toBe(false);

    fireEvent.click(save);
    await waitFor(() => expect(drawer).not.toBeInTheDocument());
    expect(mockedApi.upsertProfileAccount).toHaveBeenCalledTimes(1);
    expect(mockedApi.updateProfile).toHaveBeenNthCalledWith(2, "prof-1", { name: "Draft name" });
  });

  it("keeps an account draft after cancel/Escape; explicit discard never writes it or reports a save", async () => {
    const { drawer, service } = await openAccountDraft();
    fireEvent.click(within(drawer).getByRole("button", { name: "Close" }));
    fireEvent.click(within(await accountPrompt()).getByRole("button", { name: "Keep editing" }));
    expect(service).toHaveValue("Example service");
    fireEvent.keyDown(document, { key: "Escape" });
    const prompt = await accountPrompt();
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => expect(prompt).not.toBeInTheDocument());
    expect(service).toHaveValue("Example service");
    fireEvent.click(within(drawer).getByRole("button", { name: "Close" }));
    fireEvent.click(within(await accountPrompt()).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(screen.queryByTestId("profile-drawer")).not.toBeInTheDocument());
    expect(mockedApi.upsertProfileAccount).not.toHaveBeenCalled();
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
    expect(useUiStore.getState().toasts.some((item) => item.tone === "success")).toBe(false);
  });

  it("intercepts an outside click without losing the account editor", async () => {
    const { service } = await openAccountDraft();
    const overlay = document.querySelector(".cfm-overlay")!;
    fireEvent.pointerDown(overlay, { pointerType: "mouse", button: 0 });
    fireEvent.pointerUp(overlay, { pointerType: "mouse", button: 0 });
    fireEvent.click(overlay);
    fireEvent.click(within(await accountPrompt()).getByRole("button", { name: "Keep editing" }));
    expect(service).toHaveValue("Example service");
    expect(mockedApi.upsertProfileAccount).not.toHaveBeenCalled();
  });

  it("intercepts app Quit and denies it on cancel or validation failure", async () => {
    const { drawer, service } = await openAccountDraft();
    let decision!: Promise<boolean>;
    act(() => { decision = mayExitApp(); });
    fireEvent.click(within(await accountPrompt()).getByRole("button", { name: "Keep editing" }));
    await expect(decision).resolves.toBe(false);
    fireEvent.change(service, { target: { value: "" } });
    fireEvent.change(within(drawer).getByLabelText("Email / Username"), { target: { value: "draft" } });
    act(() => { decision = mayExitApp(); });
    fireEvent.click(within(await accountPrompt()).getByRole("button", { name: "Save Account" }));
    await expect(decision).resolves.toBe(false);
    expect(await within(drawer).findByRole("alert")).toBeInTheDocument();
    expect(mockedApi.upsertProfileAccount).not.toHaveBeenCalled();
    act(() => { decision = mayExitApp(); });
    fireEvent.click(within(await accountPrompt()).getByRole("button", { name: "Discard" }));
    await expect(decision).resolves.toBe(true);
    // If the next native close choice is background, the discarded draft is still gone.
    expect(within(drawer).queryByTestId("account-editor-form")).not.toBeInTheDocument();
    await expect(mayExitApp()).resolves.toBe(true);
  });

  it("AvatarPickerPopover lets users select Simple Icons platforms, Fluent Emoji 3D, reset default, and sends avatar_icon", async () => {
    mockedApi.createProfile.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL);
    renderProfilesView();

    await screen.findByTestId("profiles-card-grid");
    fireEvent.click(screen.getByTestId("profiles-new-btn"));
    await screen.findByTestId("quick-create-profile-modal");

    // Open picker, search platform, pick GitHub
    const trigger = screen.getByTestId("quick-create-avatar-trigger");
    expect(trigger.querySelector("[data-avatar-kind='onigiri']")).toBeTruthy();
    expect(trigger.querySelector("[data-avatar-shape='squircle']")).toBeTruthy();

    fireEvent.click(trigger);
    const search = await screen.findByTestId("avatar-platform-search");
    fireEvent.change(search, { target: { value: "git" } });
    fireEvent.click(screen.getByTestId("avatar-opt-platform-github"));
    expect(trigger.querySelector("[data-avatar-token='platform:github']")).toBeTruthy();

    // Switch to Emoji tab and select offline Fluent UI Emoji 3D (🍙)
    fireEvent.click(trigger);
    fireEvent.click(await screen.findByTestId("avatar-tab-emoji"));
    fireEvent.click(screen.getByTestId("avatar-opt-emoji-rice_ball"));
    expect(trigger.querySelector("[data-avatar-kind='emoji-3d']")).toBeTruthy();
    expect(trigger.querySelector("img")).toBeTruthy();

    // Reset back to global default inside picker, then pick TikTok and submit
    fireEvent.click(trigger);
    fireEvent.click(await screen.findByTestId("avatar-picker-reset"));
    expect(trigger.querySelector("[data-avatar-kind='onigiri']")).toBeTruthy();
    fireEvent.click(screen.getByTestId("avatar-tab-platform"));
    fireEvent.click(screen.getByTestId("avatar-opt-platform-tiktok"));

    fireEvent.click(screen.getByTestId("quick-create-submit"));
    await waitFor(() => {
      expect(mockedApi.createProfile).toHaveBeenCalledWith(
        expect.objectContaining({
          avatar_icon: "platform:tiktok",
        })
      );
    });
  });

  it("Enter inside inline Account/2FA form parses otpauth or saves account without closing ProfileDrawer, and marks draft dirty", async () => {
    mockedApi.parseOtpauthUri.mockResolvedValueOnce({
      issuer: "GitHub",
      label: "GitHub:dev@example.com",
      account_name: "dev@example.com",
      secret_base32: "JBSWY3DPEHPK3PXP",
      digits: 6,
      period: 30,
      algorithm: "SHA1",
    });
    mockedApi.upsertProfileAccount.mockResolvedValueOnce({
      ...SAMPLE_PROFILE_DETAIL.accounts[0]!,
      id: "acc-2",
      service_label: "GitHub",
      username_or_email: "dev@example.com",
    });

    renderProfilesView();
    const row1 = await screen.findByTestId("profile-row-prof-1");
    fireEvent.click(within(row1).getByRole("button", { name: "Personal Gmail" }));
    const drawer = await screen.findByTestId("profile-drawer");
    await within(drawer).findByDisplayValue("Personal Gmail");

    const saveBar = screen.getByTestId("profile-draft-save-bar");
    expect(saveBar).not.toHaveAttribute("data-dirty", "true");

    const accountsTab = within(drawer).getByTestId("drawer-tab-accounts");
    fireEvent.mouseDown(accountsTab, { button: 0 });
    fireEvent.click(accountsTab);
    fireEvent.click(within(drawer).getByRole("button", { name: /Add Account/i }));
    const editor = await within(drawer).findByTestId("account-editor-form");
    // Unedited empty inline editor is not dirty yet
    expect(saveBar).not.toHaveAttribute("data-dirty", "true");

    const otpInput = editor.querySelector("#otpauth-uri-input") as HTMLInputElement;
    fireEvent.change(otpInput, {
      target: {
        value:
          "otpauth://totp/GitHub:dev@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
      },
    });
    expect(saveBar).toHaveAttribute("data-dirty", "true");

    // Composing Enter (IME) must be ignored
    fireEvent.keyDown(otpInput, { key: "Enter", isComposing: true });
    expect(mockedApi.parseOtpauthUri).not.toHaveBeenCalled();

    // Non-composing Enter in otpauth input triggers handleParseOtpauth, not outer form save
    fireEvent.keyDown(otpInput, { key: "Enter" });
    await waitFor(() => {
      expect(mockedApi.parseOtpauthUri).toHaveBeenCalledTimes(1);
    });
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
    expect(screen.getByTestId("profile-drawer")).toBeInTheDocument();

    const secretInput = editor.querySelector(
      "#account-totp-secret"
    ) as HTMLInputElement;
    await waitFor(() => {
      expect(secretInput).toHaveValue("JBSWY3DPEHPK3PXP");
    });

    // Enter in another inline input saves account without submitting/closing ProfileDrawer
    fireEvent.keyDown(secretInput, { key: "Enter" });
    await waitFor(() => {
      expect(mockedApi.upsertProfileAccount).toHaveBeenCalledWith(
        expect.objectContaining({
          profile_id: "prof-1",
          service_label: "GitHub",
          totp_secret: "JBSWY3DPEHPK3PXP",
        })
      );
    });
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
    expect(screen.getByTestId("profile-drawer")).toBeInTheDocument();
  });

  it("ProfilesView and ProfileDrawer render error alert + Retry on load failure instead of empty/dead UI", async () => {
    mockedApi.listProfiles.mockRejectedValueOnce(
      new CfmAppError("DATABASE_ERROR", {})
    );

    renderProfilesView();
    const listError = await screen.findByTestId("profiles-load-error");
    expect(listError).toHaveAttribute("role", "alert");
    expect(screen.queryByText("No profiles yet")).not.toBeInTheDocument();

    mockedApi.listProfiles.mockResolvedValueOnce(SAMPLE_PROFILES);
    fireEvent.click(within(listError).getByRole("button", { name: "Retry" }));
    await screen.findByTestId("profile-row-prof-1");

    // ProfileDrawer edit load failure shows Retry, hides "All changes saved", and disables Save
    mockedApi.getProfileDetail.mockRejectedValueOnce(
      new CfmAppError("DATABASE_ERROR", {})
    );
    act(() => {
      useUiStore.getState().openEditProfileDrawer("prof-1", "basic");
    });
    const drawer = await screen.findByTestId("profile-drawer");
    const drawerError = await within(drawer).findByTestId(
      "profile-drawer-load-error"
    );
    expect(drawerError).toHaveAttribute("role", "alert");
    expect(within(drawer).queryByText("All changes saved")).not.toBeInTheDocument();
    expect(within(drawer).getByRole("button", { name: /^Save all$/i })).toBeDisabled();

    mockedApi.getProfileDetail.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL);
    fireEvent.click(within(drawerError).getByRole("button", { name: "Retry" }));
    await within(drawer).findByDisplayValue("Personal Gmail");
    expect(within(drawer).getByRole("button", { name: /^Save all$/i })).toBeEnabled();
  });

  it("ExportImportModal and CookieModal preserve CJK filenames and CookieModal allows crashed profiles while disabling busy dropzone", async () => {
    mockedPickSaveFile.mockResolvedValueOnce("C:\\exports\\跨境电商_美区.onp");
    mockedApi.exportProfileCookies.mockResolvedValueOnce(
      '[{"name":"sid","value":"1","domain":".example.com"}]'
    );

    const downloadedNames: string[] = [];
    const createObjectUrlSpy = vi
      .spyOn(URL, "createObjectURL")
      .mockReturnValue("blob:mock-cjk-cookie");
    const revokeObjectUrlSpy = vi
      .spyOn(URL, "revokeObjectURL")
      .mockImplementation(() => {});
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) {
        downloadedNames.push(this.download);
      });

    try {
      renderProfilesView();
      await screen.findByTestId("profile-row-prof-2");

      // 1. ExportImportModal preserves CJK and strips only unsafe filename chars
      act(() => {
        useUiStore.getState().openExportModal("prof-2", "跨境电商/美区:主号");
      });
      const exportModal = await screen.findByTestId("export-archive-modal");
      fireEvent.click(within(exportModal).getByRole("button", { name: /Browse/i }));
      await waitFor(() => {
        expect(mockedPickSaveFile).toHaveBeenCalledWith(
          expect.objectContaining({
            defaultPath: "跨境电商_美区_主号.onp",
          })
        );
      });
      act(() => {
        useUiStore.getState().closeExportImportModal();
      });

      // 2. CookieModal disables dropzone click when profile is running
      act(() => {
        useUiStore.getState().openCookieModal("prof-1", "Running Account");
      });
      const runningCookieModal = await screen.findByTestId("cookie-modal");
      const runningDropzone = within(runningCookieModal).getByTestId(
        "cookie-dropzone"
      );
      expect(runningDropzone).toHaveAttribute("aria-disabled", "true");
      const fileInput = runningDropzone.querySelector(
        'input[type="file"]'
      ) as HTMLInputElement;
      expect(fileInput).toBeDisabled();
      const inputClickSpy = vi.spyOn(fileInput, "click");
      fireEvent.click(runningDropzone);
      expect(inputClickSpy).not.toHaveBeenCalled();

      // 3. CookieModal allows "crashed" profiles and preserves CJK in saved filename
      act(() => {
        useUiStore.getState().setProfileLiveStatus("prof-2", "crashed");
        useUiStore.getState().openCookieModal("prof-2", "日本站点*主号");
      });
      const crashedCookieModal = await screen.findByTestId("cookie-modal");
      expect(
        within(crashedCookieModal).queryByTestId("cookie-idle-warning")
      ).not.toBeInTheDocument();
      const exportTab = within(crashedCookieModal).getByRole("tab", {
        name: "Export",
      });
      fireEvent.mouseDown(exportTab, { button: 0 });
      fireEvent.click(exportTab);
      fireEvent.click(
        within(crashedCookieModal).getByRole("button", {
          name: "Export Cookies",
        })
      );
      const saveBtn = await within(crashedCookieModal).findByRole("button", {
        name: "Save File",
      });
      fireEvent.click(saveBtn);
      expect(downloadedNames).toEqual(["日本站点_主号-cookies.json"]);
    } finally {
      createObjectUrlSpy.mockRestore();
      revokeObjectUrlSpy.mockRestore();
      anchorClickSpy.mockRestore();
    }
  });

  it("marks a pending target OS dirty and explains unavailable presets without writing", async () => {
    mockedApi.listDevicePresets.mockImplementation(async (os) => os === "linux" ? [] : SAMPLE_PRESETS);
    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");
    act(() => useUiStore.getState().openEditProfileDrawer("prof-1", "fingerprint"));
    const drawer = await screen.findByTestId("profile-drawer");
    await within(drawer).findByText("Windows 11 Desktop (RTX 3060)");
    expect(within(drawer).queryByRole("button", { name: /Auto Real Device/i })).not.toBeInTheDocument();
    const bar = within(drawer).getByTestId("profile-draft-save-bar");
    const save = within(bar).getByRole("button", { name: /Save All/i });
    fireEvent.click(within(drawer).getByRole("radio", { name: "Linux" }));
    await within(drawer).findByText(/No device presets are available/i);
    expect(bar).toHaveAttribute("data-dirty", "true");
    expect(save).toBeDisabled();
    expect(within(drawer).getByText(/This OS needs a device preset/i)).toBeVisible();
    selectTab(within(drawer).getByTestId("drawer-tab-basic"));
    expect(within(drawer).getByText(/This OS needs a device preset/i)).toBeVisible();
    fireEvent.click(within(drawer).getByRole("button", { name: "Close" }));
    const guard = await screen.findByText("Discard unsaved changes?");
    expect(guard).toBeInTheDocument();
    expect(mockedApi.updateProfile).not.toHaveBeenCalled();
  });

  it("ProfileDrawer sends presets and extension changes in one update; failure keeps the entire draft retryable", async () => {
    mockedApi.listDevicePresets.mockImplementation(async (os) => {
      if (os === "macos") {
        return [
          {
            preset_id: "macos-m3-retina",
            target_os: "macos",
            os_version: "14.5",
            display_label: "macOS Sonoma (Apple M3)",
            gpu_summary: "Apple M3",
            cpu_cores: 8,
            memory_gb: 16,
            screen_width: 1440,
            screen_height: 900,
            device_pixel_ratio: 2,
          },
        ];
      }
      return SAMPLE_PRESETS;
    });
    mockedApi.updateProfile.mockRejectedValueOnce(new CfmAppError("DATABASE_ERROR", {}));
    mockedApi.updateProfile.mockResolvedValueOnce(SAMPLE_PROFILE_DETAIL);

    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");
    act(() => {
      useUiStore.getState().openEditProfileDrawer("prof-1", "fingerprint");
    });
    const drawer = await screen.findByTestId("profile-drawer");
    await within(drawer).findByText("Windows 11 Desktop (RTX 3060)");

    // Switching Target OS to macOS in edit mode auto-selects the first macOS preset
    fireEvent.click(within(drawer).getByRole("radio", { name: "macOS" }));
    const macPresetBtn = await within(drawer).findByRole("button", {
      name: /macOS Sonoma \(Apple M3\)/i,
    });
    await waitFor(() => {
      expect(macPresetBtn.className).toContain("border-accent");
    });
    expect(screen.getByTestId("profile-draft-save-bar")).toHaveAttribute(
      "data-dirty",
      "true"
    );

    // Include the toggle and an explicit empty extension list in the same write.
    const extTab = screen.getByTestId("drawer-tab-extensions");
    fireEvent.mouseDown(extTab, { button: 0 });
    fireEvent.click(extTab);
    fireEvent.click(await within(drawer).findByTestId("drawer-ubo-switch"));
    fireEvent.click(within(drawer).getByRole("checkbox", { name: /Wallet Helper/ }));

    const patch = { preset_id: "macos-m3-retina", extension_ids: [], ubo_enabled: false };
    const save = within(drawer).getByRole("button", { name: /^Save all$/i });
    fireEvent.click(save);
    await within(drawer).findByText(/local database error/i);
    expect(mockedApi.updateProfile).toHaveBeenNthCalledWith(1, "prof-1", patch);
    expect(mockedApi.setProfileExtensions).not.toHaveBeenCalled();
    expect(useUiStore.getState().toasts.some((item) => item.tone === "success")).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(screen.queryByTestId("profile-drawer")).not.toBeInTheDocument());
    expect(mockedApi.updateProfile).toHaveBeenNthCalledWith(2, "prof-1", patch);
  });

  it("Batch launch suppresses success toast when all selected profiles fail to launch", async () => {
    mockedApi.launchProfile.mockRejectedValueOnce(
      new CfmAppError("PROCESS_SPAWN_FAILED", {})
    );

    renderProfilesView();
    await screen.findByTestId("profile-row-prof-2");
    fireEvent.click(screen.getByTestId("profile-select-prof-2"));
    const launchBtn = await screen.findByTestId("dock-batch-launch");
    fireEvent.click(launchBtn);

    await waitFor(() => {
      expect(mockedApi.launchProfile).toHaveBeenCalledTimes(1);
    });
    const toasts = useUiStore.getState().toasts;
    expect(toasts.some((toast) => toast.tone === "success")).toBe(false);
    expect(toasts.some((toast) => toast.tone === "danger")).toBe(true);
    // Failed selection remains checked for retry
    expect(screen.getByTestId("profiles-floating-dock")).toBeInTheDocument();
  });

  it("QuickCreate Chromium hides uBO, supports CDP opt-in, filters by engine, and surfaces non-blocking launch advisories", async () => {
    const chromiumProfile: ProfileListItem = {
      ...SAMPLE_PROFILES[1],
      id: "prof-cr-1",
      name: "Chromium Ops",
      engine_kind: "chromium",
      cdp_enabled: true,
      runtime_status: "idle",
    };
    mockedApi.listProfiles.mockResolvedValue([SAMPLE_PROFILES[0], chromiumProfile]);
    mockedApi.createProfile.mockResolvedValue(SAMPLE_PROFILE_DETAIL);
    mockedApi.launchProfile.mockResolvedValue({
      profile_id: "prof-cr-1",
      pid: 4242,
      process_start_time: 1730001000,
      bridge_port: 12345,
      started_at: 1730001000,
      engine_kind: "chromium",
      preflight: { passed: true, diagnostics: [], filtered_keys: [] },
      filtered_keys: [],
      clamping_warnings: [
        {
          field: "cpu_cores",
          requested: "16",
          clamped_to: "8",
          reason: "host_cores_limit",
        },
      ],
      extension_warnings: [
        {
          extension_id: "ext-cr-1",
          state: "unrecorded",
          expected_tree_sha256: null,
          actual_tree_sha256: "abc123",
          xpi_sha256: null,
          strict_integrity: false,
          detail: "unrecorded",
        },
      ],
    });

    renderProfilesView(
      makeBootstrap({
        active_chromium_kernel: {
          ...SAMPLE_KERNEL,
          version: "apostate-v0.5.1",
          firefox_major: 136,
          engine_kind: "chromium",
          dialect: "apostate",
          ubo_rel_path: null,
        },
      })
    );

    expect(await screen.findByTestId("profile-engine-badge-prof-cr-1")).toHaveTextContent(
      "Chromium"
    );

    // Quick Create -> switch to Chromium -> uBO pill hides, CDP pill appears
    fireEvent.click(screen.getByTestId("profiles-new-btn"));
    const modal = await screen.findByTestId("quick-create-profile-modal");
    expect(within(modal).getByTestId("quick-create-ubo-pill")).toBeInTheDocument();

    fireEvent.click(within(modal).getByTestId("quick-create-engine-chromium"));
    expect(within(modal).queryByTestId("quick-create-ubo-pill")).not.toBeInTheDocument();
    const cdpPill = within(modal).getByTestId("quick-create-cdp-pill");
    expect(cdpPill).toHaveAttribute("aria-checked", "false");
    fireEvent.click(cdpPill);
    expect(cdpPill).toHaveAttribute("aria-checked", "true");

    // Advanced -> Extensions tab also hides Firefox-only uBlock Origin card
    fireEvent.click(within(modal).getByTestId("quick-create-advanced-toggle"));
    const extTab = await within(modal).findByTestId("quick-create-tab-extensions");
    fireEvent.mouseDown(extTab, { button: 0 });
    fireEvent.click(extTab);
    expect(within(modal).queryByTestId("quick-create-ubo-card")).not.toBeInTheDocument();

    fireEvent.change(within(modal).getByTestId("quick-create-name-input"), {
      target: { value: "Chromium Ops 2" },
    });
    fireEvent.click(within(modal).getByTestId("quick-create-submit"));

    await waitFor(() => {
      expect(mockedApi.createProfile).toHaveBeenCalledWith(
        expect.objectContaining({
          name: "Chromium Ops 2",
          engine_kind: "chromium",
          cdp_enabled: true,
          ubo_enabled: false,
        })
      );
    });

    // Launching Chromium profile with clamping & extension warnings emits plain-language warning toast
    const crRow = screen.getByTestId("profile-row-prof-cr-1");
    fireEvent.click(within(crRow).getByRole("button", { name: "Open" }));
    await waitFor(() => {
      expect(mockedApi.launchProfile).toHaveBeenCalledWith("prof-cr-1", {
        force_ignore_warnings: false,
      });
    });
    const warnToast = useUiStore
      .getState()
      .toasts.find((toast) => toast.tone === "warning");
    expect(warnToast).toBeDefined();
    expect(warnToast?.message).toContain("16");
    expect(warnToast?.message).toContain("8");
    expect(warnToast?.message).not.toContain("clamping advisory");

    // Engine filter passes engine_kind to backend listProfiles
    act(() => {
      useUiStore.getState().setSelectedEngineKind("chromium");
    });
    await waitFor(() => {
      expect(mockedApi.listProfiles).toHaveBeenCalledWith(
        expect.objectContaining({ engine_kind: "chromium" })
      );
    });
  });

  it("ProfileDrawer shows Chromium read-only engine badge, custom add-on override alert, live CDP copy, Tri-State CDP patch, and safe cache clean guard", async () => {
    const runningChromiumDetail = {
      ...SAMPLE_PROFILE_DETAIL,
      engine_kind: "chromium" as const,
      cdp_enabled: true,
      cdp_port: 49201,
      cdp_ws_url: "ws://127.0.0.1:49201/devtools/browser/test-id",
      has_custom_addon_override: true,
      profile: {
        ...SAMPLE_PROFILE_DETAIL.profile,
        id: "prof-cr-run",
        name: "Running Chromium",
        engine_kind: "chromium" as const,
        cdp_enabled: true,
        ubo_enabled: false,
      },
      runtime_status: "running" as const,
    };
    const idleChromiumDetail = {
      ...runningChromiumDetail,
      cdp_enabled: false,
      cdp_port: null,
      cdp_ws_url: null,
      has_custom_addon_override: false,
      profile: {
        ...runningChromiumDetail.profile,
        id: "prof-cr-idle",
        name: "Idle Chromium",
        cdp_enabled: false,
      },
      runtime_status: "idle" as const,
    };

    mockedApi.getProfileDetail.mockImplementation(async (id) =>
      id === "prof-cr-run" ? runningChromiumDetail : idleChromiumDetail
    );
    mockedApi.cleanProfileCache.mockResolvedValue({
      profile_id: "prof-cr-idle",
      engine_kind: "chromium",
      freed_bytes: 8_000_000,
      removed_entries: 42,
      removed_paths: ["Default/Cache"],
      skipped_paths: [],
    });
    mockedApi.updateProfile.mockResolvedValue(idleChromiumDetail);

    renderProfilesView();
    await screen.findByTestId("profile-row-prof-1");

    // 1. Running Chromium profile: override alert + live ws:// copy + clean cache disabled + uBO hidden
    act(() => {
      useUiStore.getState().openEditProfileDrawer("prof-cr-run", "basic");
    });
    const drawer = await screen.findByTestId("profile-drawer");
    expect(await within(drawer).findByTestId("drawer-engine-badge")).toHaveTextContent(
      "Chromium"
    );
    expect(
      within(drawer).getByTestId("drawer-custom-addon-override-warning")
    ).toBeInTheDocument();

    const autoTab = within(drawer).getByTestId("drawer-tab-automation");
    fireEvent.mouseDown(autoTab, { button: 0 });
    fireEvent.click(autoTab);
    expect(
      await within(drawer).findByTestId("drawer-cdp-ws-url")
    ).toHaveTextContent(
      "ws://127.0.0.1:49201/devtools/browser/test-id"
    );
    fireEvent.click(within(drawer).getByTestId("drawer-cdp-copy-ws"));
    await waitFor(() => {
      expect(mockedWriteClipboard).toHaveBeenCalledWith(
        "ws://127.0.0.1:49201/devtools/browser/test-id"
      );
    });

    const extTab = screen.getByTestId("drawer-tab-extensions");
    fireEvent.mouseDown(extTab, { button: 0 });
    fireEvent.click(extTab);
    expect(
      await within(drawer).findByTestId("drawer-clean-cache-btn")
    ).toBeDisabled();
    expect(
      within(drawer).queryByTestId("drawer-ubo-switch")
    ).not.toBeInTheDocument();

    // 2. Idle Chromium: clean cache enabled + toggling CDP sends ONLY cdp_enabled
    act(() => {
      useUiStore.getState().closeProfileDrawer();
    });
    act(() => {
      useUiStore.getState().openEditProfileDrawer("prof-cr-idle", "basic");
    });
    const idleDrawer = await screen.findByTestId("profile-drawer");
    const idleExtTab = within(idleDrawer).getByTestId("drawer-tab-extensions");
    fireEvent.mouseDown(idleExtTab, { button: 0 });
    fireEvent.click(idleExtTab);
    const cleanBtn = await within(idleDrawer).findByTestId(
      "drawer-clean-cache-btn"
    );
    await waitFor(() => expect(cleanBtn).not.toBeDisabled());
    fireEvent.click(cleanBtn);
    await waitFor(() => {
      expect(mockedApi.cleanProfileCache).toHaveBeenCalledWith("prof-cr-idle");
    });

    const idleAutoTab = within(idleDrawer).getByTestId("drawer-tab-automation");
    fireEvent.mouseDown(idleAutoTab, { button: 0 });
    fireEvent.click(idleAutoTab);
    fireEvent.click(
      await within(idleDrawer).findByTestId("drawer-cdp-switch")
    );
    fireEvent.click(within(idleDrawer).getByRole("button", { name: /^Save all$/i }));
    await waitFor(() => {
      expect(mockedApi.updateProfile).toHaveBeenCalledWith("prof-cr-idle", {
        cdp_enabled: true,
      });
    });
  });

  it("ExportImportModal enforces skip_cache default, >50k alert, Chromium cookie snapshot & warning mapping; CookieModal obeys Chromium CDP matrix", async () => {
    const crRunningCdp: ProfileListItem = {
      ...SAMPLE_PROFILES[0],
      id: "prof-cr-live",
      name: "Live CDP Chromium",
      engine_kind: "chromium",
      cdp_enabled: true,
      runtime_status: "running",
    };
    const crRunningNoCdp: ProfileListItem = {
      ...SAMPLE_PROFILES[0],
      id: "prof-cr-nocdp",
      name: "No-CDP Chromium",
      engine_kind: "chromium",
      cdp_enabled: false,
      runtime_status: "running",
    };
    const crIdle: ProfileListItem = {
      ...SAMPLE_PROFILES[1],
      id: "prof-cr-idle-export",
      name: "Idle Chromium Export",
      engine_kind: "chromium",
      cdp_enabled: false,
      runtime_status: "idle",
    };
    mockedApi.listProfiles.mockResolvedValue([crRunningCdp, crRunningNoCdp, crIdle]);
    mockedApi.inspectProfileDiskUsage.mockResolvedValue({
      profile_id: "prof-cr-idle-export",
      engine_kind: "chromium",
      state_bytes: 50_000_000,
      safe_cache_bytes: 120_000_000,
      total_bytes: 170_000_000,
      estimated_entries_with_cache: 92_000,
      estimated_entries_without_cache: 55_000,
    });
    mockedApi.exportProfileArchive.mockResolvedValue({
      profile_id: "prof-cr-idle-export",
      dest_path: "/tmp/cr.onp",
      encrypted: false,
      size_bytes: 4_096,
      accounts_exported: 0,
      extensions_exported: 0,
      exported_at: 1730001000,
    });
    mockedApi.importProfileArchive.mockResolvedValue({
      ...SAMPLE_PROFILE_DETAIL,
      was_encrypted: false,
      accounts_imported: 1,
      extensions_bound: 0,
      missing_extensions: [],
      cookie_snapshot_restored: false,
      cookie_snapshot_warning: "chromium_kernel_not_installed",
    });

    renderProfilesView();
    await screen.findByTestId("profile-row-prof-cr-idle-export");

    // 1. Export modal: skip_cache defaults checked, >50k warning displays, Chromium cookie snapshot checked
    act(() => {
      useUiStore
        .getState()
        .openExportModal("prof-cr-idle-export", "Idle Chromium Export");
    });
    const exportModal = await screen.findByTestId("export-archive-modal");
    const skipCacheBox = within(exportModal).getByTestId(
      "archive-skip-cache-checkbox"
    ) as HTMLInputElement;
    expect(skipCacheBox.checked).toBe(true);
    expect(
      await within(exportModal).findByTestId("archive-entry-limit-warning")
    ).toBeInTheDocument();

    const snapshotBox = within(exportModal).getByTestId(
      "archive-cookie-snapshot-checkbox"
    ) as HTMLInputElement;
    expect(snapshotBox.checked).toBe(false);
    fireEvent.click(snapshotBox);
    expect(snapshotBox.checked).toBe(true);

    // Uncheck encryption to submit without password, fill path
    fireEvent.click(within(exportModal).getByLabelText(/Encrypt archive/i));
    fireEvent.change(within(exportModal).getByLabelText(/Output File Path/i), {
      target: { value: "/tmp/cr.onp" },
    });
    fireEvent.click(within(exportModal).getByRole("button", { name: "Export Archive" }));

    await waitFor(() => {
      expect(mockedApi.exportProfileArchive).toHaveBeenCalledWith(
        "prof-cr-idle-export",
        "/tmp/cr.onp",
        null,
        expect.objectContaining({
          skip_cache: true,
          include_cookie_snapshot: true,
        })
      );
    });

    // 2. Import modal maps chromium_kernel_not_installed cleanly
    act(() => {
      useUiStore.getState().openImportModal();
    });
    const importModal = await screen.findByTestId("import-archive-modal");
    fireEvent.change(within(importModal).getByLabelText(/Archive File Path/i), {
      target: { value: "/tmp/cr.onp" },
    });
    fireEvent.click(within(importModal).getByRole("button", { name: "Import Archive" }));
    expect(
      await within(importModal).findByTestId("archive-cookie-snapshot-warning")
    ).toHaveTextContent(/no active Chromium kernel is installed/i);

    // 3. CookieModal Chromium matrix: running + CDP enabled -> allowed with live CDP hint
    act(() => {
      useUiStore.getState().closeExportImportModal();
      useUiStore.getState().openCookieModal("prof-cr-live", "Live CDP Chromium");
    });
    const liveCookieModal = await screen.findByTestId("cookie-modal");
    expect(
      within(liveCookieModal).getByTestId("cookie-chromium-live-cdp-hint")
    ).toBeInTheDocument();
    expect(
      within(liveCookieModal).queryByTestId("cookie-idle-warning")
    ).not.toBeInTheDocument();

    // 4. CookieModal Chromium running + CDP disabled -> blocked with warning
    act(() => {
      useUiStore.getState().openCookieModal("prof-cr-nocdp", "No-CDP Chromium");
    });
    const blockedCookieModal = await screen.findByTestId("cookie-modal");
    expect(
      await within(blockedCookieModal).findByTestId("cookie-idle-warning")
    ).toHaveTextContent(/CDP disabled/i);
  });

  it("ProfileDrawer 6-section rail, basic kernel card, install link, and proxy auto-route", async () => {
    const switchTab = (container: HTMLElement, id: string) => {
      const tab = within(container).getByTestId(`drawer-tab-${id}`);
      fireEvent.mouseDown(tab, { button: 0 });
      fireEvent.click(tab);
      return tab;
    };

    const chromiumNoKernelDetail = {
      ...SAMPLE_PROFILE_DETAIL,
      engine_kind: "chromium" as const,
      cdp_enabled: false,
      profile: {
        ...SAMPLE_PROFILE_DETAIL.profile,
        id: "prof-cr-nokernel",
        name: "Uninstalled Chromium",
        engine_kind: "chromium" as const,
        kernel_version: null,
        ubo_enabled: false,
      },
      runtime_status: "idle" as const,
    };

    mockedApi.getProfileDetail.mockImplementation(async (id) =>
      id === "prof-cr-nokernel" ? chromiumNoKernelDetail : SAMPLE_PROFILE_DETAIL
    );
    mockedApi.listInstalledKernels.mockResolvedValue([SAMPLE_KERNEL]);

    renderProfilesView(makeBootstrap({ active_chromium_kernel: null }));
    await screen.findByTestId("profile-row-prof-1");

    // 1. Create mode: kernel selector in basic + all 6 rail sections
    act(() => {
      useUiStore.getState().openCreateProfileDrawer();
    });
    const drawer = await screen.findByTestId("profile-drawer");
    const kernelCard = within(drawer).getByTestId("drawer-engine-kernel-card");
    expect(
      within(kernelCard).getByTestId("drawer-kernel-select")
    ).toHaveTextContent(`Follow default kernel (${SAMPLE_KERNEL.version})`);

    switchTab(drawer, "network");
    expect(
      await within(drawer).findByTestId("drawer-network-panel")
    ).toBeInTheDocument();
    expect(within(drawer).getByTestId("drawer-proxy-select")).toBeInTheDocument();

    switchTab(drawer, "fingerprint");
    expect(
      await within(drawer).findByTestId("drawer-fingerprint-panel")
    ).toBeInTheDocument();
    expect(
      within(drawer).queryByTestId("drawer-kernel-select")
    ).not.toBeInTheDocument();

    switchTab(drawer, "accounts");
    const accountsPanel = await within(drawer).findByTestId(
      "drawer-accounts-panel"
    );
    expect(accountsPanel).toHaveTextContent(/Save this profile first/i);

    switchTab(drawer, "automation");
    const autoPanel = await within(drawer).findByTestId(
      "drawer-automation-panel"
    );
    expect(autoPanel).toHaveTextContent(
      /Local CDP snippets apply to Chromium profiles/i
    );

    switchTab(drawer, "extensions");
    expect(
      await within(drawer).findByTestId("drawer-extensions-panel")
    ).toBeInTheDocument();

    // 2. Edit Chromium with missing kernel -> install link deep-links
    act(() => {
      useUiStore.getState().closeProfileDrawer();
      useUiStore.getState().openEditProfileDrawer("prof-cr-nokernel", "basic");
    });
    const crDrawer = await screen.findByTestId("profile-drawer");
    const installBtn = await within(crDrawer).findByTestId(
      "drawer-install-kernel-btn"
    );
    expect(
      within(crDrawer).getByTestId("drawer-engine-kernel-card")
    ).toHaveTextContent("Not installed");
    fireEvent.click(installBtn);

    await waitFor(() => {
      const state = useUiStore.getState();
      expect(state.activeNav).toBe("settings");
      expect(state.activeSettingsSection).toBe("kernels");
      expect(state.activeKernelEngineTab).toBe("chromium");
      expect(state.profileDrawer.open).toBe(false);
    });

    // 3. Legacy (id, "basic", "proxy") call auto-routes to "network" tab
    act(() => {
      useUiStore.getState().setActiveNav("profiles");
      useUiStore.getState().openEditProfileDrawer("prof-1", "basic", "proxy");
    });
    expect(useUiStore.getState().profileDrawer.initialTab).toBe("network");
    const routedDrawer = await screen.findByTestId("profile-drawer");
    expect(
      within(routedDrawer).getByTestId("drawer-tab-network")
    ).toHaveAttribute("data-state", "active");
    expect(
      await within(routedDrawer).findByTestId("drawer-proxy-select")
    ).toBeInTheDocument();
  });

  it("offers one set of actions on a clean start and keeps setup optional", async () => {
    mockedApi.listProfiles.mockResolvedValue([]);
    renderProfilesView(makeBootstrap({ active_kernel: null }));
    await screen.findByText("No profiles yet");
    expect(screen.getByRole("button", { name: "New" })).toBe(screen.getByTestId("profiles-new-btn"));
    expect(screen.getByRole("button", { name: "Import profile (.onp)" })).toBeEnabled();
    expect(screen.queryByTestId("kernel-onboarding-banner")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Install or import a kernel" }));
    expect(useUiStore.getState().activeSettingsSection).toBe("kernels");
    expect(mockedApi.fetchRemoteKernels).not.toHaveBeenCalled();
  });

  it("keeps creation and filter recovery available for an empty search", async () => {
    useUiStore.setState({ searchQuery: "no match" });
    mockedApi.listProfiles.mockImplementation(async (filter) => filter ? [] : SAMPLE_PROFILES);
    renderProfilesView();
    await screen.findByText("No matching profiles");
    expect(screen.getByRole("button", { name: "New" })).toBeEnabled();
    expect(screen.queryByText("No profiles yet")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByTestId("profile-row-prof-2")).toBeInTheDocument();
  });

  it.each(["grid", "list"] as const)("offers the correct kernel before launching in %s", async (view) => {
    useUiStore.setState({ profilesViewMode: view });
    mockedApi.listProfiles.mockResolvedValue([
      ...SAMPLE_PROFILES,
      { ...SAMPLE_PROFILES[1]!, id: "chromium", engine_kind: "chromium", name: "Research" },
    ]);
    renderProfilesView();
    const row = await screen.findByTestId("profile-row-chromium");
    expect(screen.getByTestId("stop-btn-prof-1")).toBeEnabled();
    expect(screen.getByTestId("launch-btn-prof-2")).toBeEnabled();
    fireEvent.click(within(row).getByRole("button", { name: /Install Chromium/i }));
    expect(useUiStore.getState().missingKernelPrompt).toMatchObject({
      engine: "chromium", profileId: "chromium", profileName: "Research", missingVersion: null,
    });
    act(() => useUiStore.getState().closeMissingKernelPrompt());
    fireEvent.keyDown(row, { key: "Enter", ctrlKey: true });
    expect(useUiStore.getState().missingKernelPrompt?.profileId).toBe("chromium");
    expect(mockedApi.launchProfile).not.toHaveBeenCalled();
    expect(mockedApi.fetchRemoteKernels).not.toHaveBeenCalled();
  });

  it("checks pinned kernels against the right engine including inactive installations", async () => {
    const pinned = { ...SAMPLE_PROFILES[1]!, kernel_version: "v150" };
    mockedApi.listProfiles.mockResolvedValue([
      pinned, { ...pinned, id: "chromium", engine_kind: "chromium" },
    ]);
    mockedApi.listInstalledKernels.mockResolvedValue([{ ...SAMPLE_KERNEL, version: "v150", is_active: false }]);
    renderProfilesView();
    const install = await screen.findByTestId("install-kernel-chromium");
    expect(screen.getByTestId("launch-btn-prof-2")).toBeEnabled();
    fireEvent.click(install);
    expect(useUiStore.getState().missingKernelPrompt).toMatchObject({
      engine: "chromium", errorCode: "KERNEL_NOT_FOUND", missingVersion: "v150",
    });
    expect(mockedApi.launchProfile).not.toHaveBeenCalled();
  });

  it("keeps the launch fallback when the inventory is unavailable and follows subsequent installs", async () => {
    const pinned = { ...SAMPLE_PROFILES[1]!, engine_kind: "chromium" as const, kernel_version: "v150" };
    mockedApi.listProfiles.mockResolvedValue([pinned]);
    mockedApi.listInstalledKernels.mockRejectedValueOnce(new CfmAppError("IO_ERROR"));
    const { queryClient } = renderProfilesView(makeBootstrap({ active_kernel: null }));
    expect(await screen.findByText("No Chromium kernel installed")).toBeInTheDocument();
    await waitFor(() => expect(queryClient.getQueryState(queryKeys.kernels)?.status).toBe("error"));
    expect(screen.getByTestId("launch-btn-prof-2")).toBeEnabled();
    await act(async () => { await queryClient.invalidateQueries({ queryKey: queryKeys.kernels }); });
    expect(await screen.findByTestId("install-kernel-prof-2")).toHaveAccessibleName(/Chromium v150/);
    mockedApi.listInstalledKernels.mockResolvedValueOnce([
      { ...SAMPLE_KERNEL, engine_kind: "chromium", version: "v150" },
    ]);
    await act(async () => { await queryClient.invalidateQueries({ queryKey: queryKeys.kernels }); });
    await waitFor(() => expect(queryClient.getQueryState(queryKeys.kernels)?.fetchStatus).toBe("idle"));
    expect(screen.getByTestId("launch-btn-prof-2")).toBeEnabled();
    expect(mockedApi.fetchRemoteKernels).not.toHaveBeenCalled();
  });

  it("single and batch launch open missingKernelPrompt without redundant danger toast", async () => {
    const crIdle1: ProfileListItem = {
      ...SAMPLE_PROFILES[1],
      id: "prof-cr-a",
      name: "Chromium Alpha",
      engine_kind: "chromium",
      runtime_status: "idle",
    };
    const crIdle2: ProfileListItem = {
      ...SAMPLE_PROFILES[1],
      id: "prof-cr-b",
      name: "Chromium Beta",
      engine_kind: "chromium",
      runtime_status: "idle",
    };
    mockedApi.listProfiles.mockResolvedValue([
      SAMPLE_PROFILES[1],
      crIdle1,
      crIdle2,
    ]);

    // An installed kernel may have been removed outside this window since bootstrap.
    renderProfilesView(makeBootstrap({ active_chromium_kernel: { ...SAMPLE_KERNEL, engine_kind: "chromium" } }));
    const rowA = await screen.findByTestId("profile-row-prof-cr-a");

    // 1. Single launch -> KERNEL_NOT_INSTALLED
    mockedApi.launchProfile.mockRejectedValueOnce(
      new CfmAppError("KERNEL_NOT_INSTALLED", { engine: "chromium" })
    );
    fireEvent.click(within(rowA).getByRole("button", { name: "Open" }));

    await waitFor(() => {
      expect(useUiStore.getState().missingKernelPrompt).toEqual({
        engine: "chromium",
        profileId: "prof-cr-a",
        profileName: "Chromium Alpha",
        errorCode: "KERNEL_NOT_INSTALLED",
        missingVersion: null,
      });
    });
    expect(useUiStore.getState().liveStatuses["prof-cr-a"]).toBe("idle");
    expect(
      useUiStore.getState().toasts.some((toast) => toast.tone === "danger")
    ).toBe(false);

    // 2. Single launch -> KERNEL_NOT_FOUND with pinned version
    act(() => {
      useUiStore.getState().closeMissingKernelPrompt();
      useUiStore.getState().clearToasts();
    });
    mockedApi.launchProfile.mockRejectedValueOnce(
      new CfmAppError("KERNEL_NOT_FOUND", {
        engine: "camoufox",
        version: "v158.0-beta.1",
      })
    );
    const rowFx = screen.getByTestId("profile-row-prof-2");
    fireEvent.click(within(rowFx).getByRole("button", { name: "Open" }));

    await waitFor(() => {
      expect(useUiStore.getState().missingKernelPrompt).toEqual({
        engine: "camoufox",
        profileId: "prof-2",
        profileName: "Ads Manager #02",
        errorCode: "KERNEL_NOT_FOUND",
        missingVersion: "v158.0-beta.1",
      });
    });
    expect(
      useUiStore.getState().toasts.some((toast) => toast.tone === "danger")
    ).toBe(false);

    // 3. Batch launch -> aggregates failedCount across 2 Chromium profiles
    act(() => {
      useUiStore.getState().closeMissingKernelPrompt();
      useUiStore.getState().clearToasts();
    });
    mockedApi.launchProfile
      .mockRejectedValueOnce(
        new CfmAppError("KERNEL_NOT_INSTALLED", { engine: "chromium" })
      )
      .mockRejectedValueOnce(
        new CfmAppError("KERNEL_NOT_INSTALLED", { engine: "chromium" })
      );

    fireEvent.click(screen.getByTestId("profile-select-prof-cr-a"));
    fireEvent.click(screen.getByTestId("profile-select-prof-cr-b"));
    fireEvent.click(await screen.findByTestId("dock-batch-launch"));

    await waitFor(() => {
      expect(useUiStore.getState().missingKernelPrompt).toMatchObject({
        engine: "chromium",
        errorCode: "KERNEL_NOT_INSTALLED",
        missingVersion: null,
        failedCount: 2,
      });
    });
    expect(
      useUiStore.getState().toasts.some((toast) => toast.tone === "success")
    ).toBe(false);
    expect(
      useUiStore.getState().toasts.some((toast) => toast.tone === "danger")
    ).toBe(false);
  });

  it(
    "MissingKernelDialog stays closable while download runs, guards cancel race, and hides pinned UI on batch",
    async () => {
    let rejectFirstDownload!: (err: unknown) => void;
    const pendingDownload = new Promise<KernelRecord>((_resolve, reject) => {
      rejectFirstDownload = reject;
    });
    mockedApi.fetchRemoteKernels.mockResolvedValueOnce([
      {
        tag_name: "v0.5.0",
        version: "apostate-v0.5.0",
        firefox_major: 155,
        engine_kind: "chromium",
        dialect: "apostate",
        source_repo: "heretic-tech/apostate",
        chromium_version: "155.0.8059.31",
        prerelease: false,
        published_at: "2026-12-01T00:00:00Z",
        asset_name: "apostate.tar.zst",
        download_url: "https://example.invalid/apostate.tar.zst",
        size_bytes: 100_000_000,
        sha256: "abc123",
        interface_version: 2,
        manifest: null,
      },
    ]);
    mockedApi.downloadKernel.mockReturnValueOnce(pendingDownload);

    const bootstrap = makeBootstrap({ active_chromium_kernel: null });
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 0 } },
    });
    render(
      <QueryClientProvider client={qc}>
        <TooltipProvider delayDuration={0}>
          <KernelOnboardingBanner activeKernel={null} />
          <MissingKernelDialog bootstrap={bootstrap} />
          <ToastViewport />
        </TooltipProvider>
      </QueryClientProvider>
    );

    act(() => {
      useUiStore.getState().openMissingKernelPrompt({
        engine: "chromium",
        profileId: "prof-cr-1",
        profileName: "Cr One",
        errorCode: "KERNEL_NOT_INSTALLED",
        missingVersion: null,
      });
    });

    const firstDialog = await screen.findByTestId("missing-kernel-dialog");
    fireEvent.click(
      within(firstDialog).getByTestId("missing-kernel-download-btn")
    );

    await waitFor(() => {
      expect(useUiStore.getState().missingKernelPrompt).toBeNull();
      expect(useUiStore.getState().kernelDownload?.version).toBe(
        "apostate-v0.5.0"
      );
    });

    // Banner labels active Chromium download without hardcoded "Camoucat"
    const banner = screen.getByTestId("kernel-onboarding-banner");
    expect(banner).toHaveTextContent("Downloading apostate-v0.5.0");
    expect(banner).not.toHaveTextContent("Installing Camoucat");

    // Reopen dialog while download is still pending: closable + settings enabled
    act(() => {
      useUiStore.getState().openMissingKernelPrompt({
        engine: "camoufox",
        profileId: "prof-fx-2",
        profileName: "Fx Two",
        errorCode: "KERNEL_NOT_FOUND",
        missingVersion: "v158.0-beta.1",
      });
    });

    const reopened = await screen.findByTestId("missing-kernel-dialog");
    expect(
      within(reopened).getByTestId("missing-kernel-open-settings-btn")
    ).not.toBeDisabled();
    expect(
      within(reopened).getByTestId("missing-kernel-use-default-btn")
    ).not.toBeDisabled();
    expect(
      within(reopened).getByTestId("missing-kernel-download-btn")
    ).toBeDisabled();
    expect(reopened).toHaveTextContent(
      "Another kernel download is already in progress."
    );
    fireEvent.click(within(reopened).getByRole("button", { name: "Close" }));
    await waitFor(() => {
      expect(useUiStore.getState().missingKernelPrompt).toBeNull();
    });

    // Late rejection of cancelled download must NOT clear a newer download
    act(() => {
      useUiStore.getState().setKernelDownload(
        {
          version: "apostate-v0.5.1",
          phase: "downloading",
          downloaded_bytes: 10,
          total_bytes: 100,
          speed_bps: 5,
          error: null,
        },
        "chromium"
      );
    });
    await act(async () => {
      rejectFirstDownload(new CfmAppError("DOWNLOAD_CANCELLED"));
      await Promise.resolve();
    });
    expect(useUiStore.getState().kernelDownload?.version).toBe(
      "apostate-v0.5.1"
    );

    // Batch failure (failedCount: 2) hides single-profile pinned title & Switch btn
    act(() => {
      useUiStore.getState().setKernelDownload(null);
      useUiStore.getState().openMissingKernelPrompt({
        engine: "camoufox",
        profileId: "prof-2",
        profileName: "Ads Manager #02",
        errorCode: "KERNEL_NOT_FOUND",
        missingVersion: "v158.0-beta.1",
        failedCount: 2,
      });
    });

    const batchDialog = await screen.findByTestId("missing-kernel-dialog");
    expect(batchDialog).toHaveTextContent("Camoucat kernel required");
    expect(batchDialog).not.toHaveTextContent(
      "Pinned kernel version unavailable"
    );
    expect(
      within(batchDialog).queryByTestId("missing-kernel-use-default-btn")
    ).not.toBeInTheDocument();
  });
});
