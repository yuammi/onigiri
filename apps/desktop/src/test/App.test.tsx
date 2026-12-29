import * as React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { flushSync } from "react-dom";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "@/App";
import { TooltipProvider } from "@/components/ui";
import { changeAppLanguage } from "@/i18n";
import type {
  AccountTotpEntry,
  AppBootstrap,
  AppSettings,
  BackupInfo,
  ExtensionRecord,
  GeoIpStatus,
  GroupWithCount,
  KernelRecord,
  ListProfilesFilter,
  ProfileListItem,
  ProxyHealthReport,
  ProxyNode,
  TagWithCount,
  TrashProfileEntry,
  UpdateSettingsPatch,
  VaultStatus,
} from "@/lib/api";
import { api } from "@/lib/api";
import { registerBeforeAppExit } from "@/lib/beforeAppExit";
import { DEFAULT_BRAND } from "@/lib/brand";
import { CFM_EVENTS, type CfmEventChannel, type CfmEventPayloadMap } from "@/lib/events";
import { createAppQueryClient } from "@/lib/queryClient";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

type EventCallbackEntry = {
  id: number;
  event: string;
  cb: (ev: { event: string; id: number; payload: unknown }) => void;
};

interface MockTauriHarness {
  emit<K extends CfmEventChannel>(channel: K, payload: CfmEventPayloadMap[K]): void;
  hasListener(channel: CfmEventChannel): boolean;
  invokeLog: Array<{ cmd: string; args: Record<string, unknown> }>;
  clipboardWrites: string[];
  state: {
    vaultStatus: VaultStatus;
    settings: AppSettings;
    profiles: ProfileListItem[];
    proxies: ProxyNode[];
    groups: GroupWithCount[];
    tags: TagWithCount[];
    kernels: KernelRecord[];
    extensions: ExtensionRecord[];
    trash: TrashProfileEntry[];
    backups: BackupInfo[];
    geoip: GeoIpStatus;
    runningIds: string[];
    totpCodes: AccountTotpEntry[];
  };
  uninstall(): void;
}

const NOW_MS = 1_765_000_000_000;

function createMockTauriHarness(
  overrides: {
    vaultStatus?: Partial<VaultStatus>;
    settings?: Partial<AppSettings>;
    runtimeMode?: "installed" | "portable";
    emitVaultEventOnLock?: boolean;
    onGetAppBootstrap?: (
      buildBootstrap: () => AppBootstrap,
      callIndex: number
    ) => Promise<AppBootstrap> | AppBootstrap;
    onGetProfileTotpCodes?: (
      profileIds: string[],
      callIndex: number
    ) => Promise<AccountTotpEntry[]> | AccountTotpEntry[];
  } = {}
): MockTauriHarness {
  let nextCallbackId = 1;
  let nextEventId = 1;
  let bootstrapCallIndex = 0;
  let totpCallIndex = 0;
  const callbacks = new Map<number, (ev: { event: string; id: number; payload: unknown }) => void>();
  const listeners = new Map<number, EventCallbackEntry>();
  const invokeLog: Array<{ cmd: string; args: Record<string, unknown> }> = [];
  const clipboardWrites: string[] = [];

  const activeKernel: KernelRecord = {
    version: "159.0-beta.43",
    firefox_major: 159,
    dir_rel_path: "kernels/camoufox-159.0-beta.43",
    sha256: "deadbeef".repeat(8),
    source: "github",
    ubo_rel_path: "kernels/camoufox-159.0-beta.43/addons/UBO",
    is_active: true,
    installed_at: NOW_MS - 3_600_000,
  };

  const state: MockTauriHarness["state"] = {
    vaultStatus: {
      mode: "seamless",
      unlocked: true,
      key_storage: "os_keyring",
      portable_unprotected: false,
      idle_lock_minutes: null,
      ...overrides.vaultStatus,
    },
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
      ...overrides.settings,
    },
    groups: [
      {
        group: {
          id: "grp-ads",
          name: "Google Ads",
          color: "#2563EB",
          sort_order: 0,
          revision: 1,
          created_at: NOW_MS - 86_400_000,
          updated_at: NOW_MS - 86_400_000,
          deleted_at: null,
        },
        profile_count: 1,
      },
    ],
    tags: [
      {
        tag: {
          id: "tag-vip",
          name: "VIP",
          color: "#16A34A",
          revision: 1,
          created_at: NOW_MS - 86_400_000,
          updated_at: NOW_MS - 86_400_000,
          deleted_at: null,
        },
        profile_count: 1,
      },
    ],
    proxies: [
      {
        id: "proxy-us-1",
        name: "US Residential",
        protocol: "socks5",
        host: "198.51.100.12",
        port: 1080,
        username: "user1",
        has_password: true,
        last_exit_ip: "198.51.100.12",
        last_country: "US",
        last_city: "New York",
        last_timezone: "America/New_York",
        last_latitude: 40.7128,
        last_longitude: -74.006,
        last_latency_ms: 38,
        health_status: "ok",
        last_checked_at: NOW_MS - 60_000,
        revision: 1,
        created_at: NOW_MS - 86_400_000,
        updated_at: NOW_MS - 60_000,
        deleted_at: null,
      },
      {
        id: "proxy-de-2",
        name: "DE Static",
        protocol: "http",
        host: "192.0.2.44",
        port: 8080,
        username: null,
        has_password: false,
        last_exit_ip: "192.0.2.44",
        last_country: "DE",
        last_city: "Frankfurt",
        last_timezone: "Europe/Berlin",
        last_latitude: 50.1109,
        last_longitude: 8.6821,
        last_latency_ms: 95,
        health_status: "ok",
        last_checked_at: NOW_MS - 120_000,
        revision: 1,
        created_at: NOW_MS - 86_400_000,
        updated_at: NOW_MS - 120_000,
        deleted_at: null,
      },
    ],
    profiles: [
      {
        id: "prof-1",
        name: "Ads Account #01",
        group_id: "grp-ads",
        proxy_id: "proxy-us-1",
        kernel_version: null,
        startup_urls: ["https://ads.example.test"],
        notes: "Primary campaign profile",
        status_badge: "Ready",
        color: "#2563EB",
        ubo_enabled: true,
        launch_count: 5,
        last_used_at: NOW_MS - 600_000,
        revision: 2,
        created_at: NOW_MS - 86_400_000,
        updated_at: NOW_MS - 600_000,
        deleted_at: null,
        runtime_status: "idle",
        preset_id: "win11-rtx4060",
        target_os: "windows",
        device_label: "Win11 · RTX 4060",
        gpu_summary: "RTX 4060",
        primary_email: "ads01@example.test",
        has_totp: true,
        tag_ids: ["tag-vip"],
      },
      {
        id: "prof-2",
        name: "Organic Store #02",
        group_id: null,
        proxy_id: "proxy-de-2",
        kernel_version: null,
        startup_urls: [],
        notes: "",
        status_badge: null,
        color: null,
        ubo_enabled: true,
        launch_count: 1,
        last_used_at: null,
        revision: 1,
        created_at: NOW_MS - 43_200_000,
        updated_at: NOW_MS - 43_200_000,
        deleted_at: null,
        runtime_status: "idle",
        preset_id: "macos-m3",
        target_os: "macos",
        device_label: "macOS 14 · Apple M3",
        gpu_summary: "Apple M3",
        primary_email: null,
        has_totp: false,
        tag_ids: [],
      },
    ],
    kernels: [activeKernel],
    extensions: [
      {
        id: "ext-1",
        addon_id: "cookie-editor@example.org",
        name: "Cookie Editor",
        version: "1.12.0",
        icon_rel_path: null,
        dir_rel_path: "extensions/ext-1",
        enabled_by_default: true,
        revision: 1,
        created_at: NOW_MS - 86_400_000,
        updated_at: NOW_MS - 86_400_000,
        deleted_at: null,
      },
    ],
    trash: [
      {
        profile: {
          id: "prof-trash-1",
          name: "Old Archived Account",
          group_id: null,
          proxy_id: null,
          kernel_version: null,
          startup_urls: [],
          notes: "Deprecated",
          status_badge: null,
          color: null,
          ubo_enabled: true,
          launch_count: 3,
          last_used_at: NOW_MS - 86_400_000 * 5,
          revision: 2,
          created_at: NOW_MS - 86_400_000 * 10,
          updated_at: NOW_MS - 86_400_000 * 2,
          deleted_at: NOW_MS - 86_400_000 * 2,
        },
        deleted_at: NOW_MS - 86_400_000 * 2,
        expires_at: NOW_MS + 86_400_000 * 28,
        days_remaining: 28,
        size_bytes: 2_450_000,
      },
    ],
    backups: [
      {
        file_name: "manager-20261204-050000.db",
        rel_path: "db/backups/manager-20261204-050000.db",
        size_bytes: 131_072,
        created_at: NOW_MS - 1_800_000,
      },
    ],
    geoip: {
      available: false,
      rel_path: null,
      file_size_bytes: null,
      database_type: null,
      build_epoch: null,
      ip_version: null,
    },
    runningIds: [],
    totpCodes: [
      {
        account_id: "acc-1",
        profile_id: "prof-1",
        code: "482910",
        remaining_seconds: 24,
        period: 30,
      },
    ],
  };

  const buildBootstrap = (): AppBootstrap => ({
    brand: DEFAULT_BRAND,
    runtime_mode: overrides.runtimeMode ?? "installed",
    data_root: "/home/tester/.local/share/Onigiri",
    vault_status: { ...state.vaultStatus },
    active_kernel: state.kernels.find((k) => k.is_active) ?? null,
    settings: { ...state.settings },
    geoip_status: { ...state.geoip },
    counts: {
      profiles: state.profiles.length,
      running_profiles: state.runningIds.length,
      trash_profiles: state.trash.length,
      groups: state.groups.length,
      tags: state.tags.length,
      proxies: state.proxies.length,
      extensions: state.extensions.length,
      kernels: state.kernels.length,
    },
    capabilities: {
      max_local_profiles: null,
      supports_cloud_sync: false,
      supports_team_workspace: false,
      telemetry_enabled: false,
    },
  });

  const invoke = async (cmd: string, args: Record<string, unknown> = {}) => {
    invokeLog.push({ cmd, args });

    switch (cmd) {
      case "plugin:event|listen": {
        const eventName = String(args.event ?? "");
        const handlerId = Number(args.handler);
        const cb = callbacks.get(handlerId);
        const eventId = nextEventId++;
        if (cb) {
          listeners.set(eventId, { id: eventId, event: eventName, cb });
        }
        return eventId;
      }
      case "plugin:event|unlisten": {
        const eventId = Number(args.eventId);
        listeners.delete(eventId);
        return null;
      }
      case "plugin:clipboard-manager|write_text": {
        clipboardWrites.push(String(args.text ?? ""));
        return null;
      }
      case "get_app_bootstrap": {
        bootstrapCallIndex += 1;
        if (overrides.onGetAppBootstrap) {
          return await overrides.onGetAppBootstrap(
            buildBootstrap,
            bootstrapCallIndex
          );
        }
        return buildBootstrap();
      }
      case "get_running_profile_ids":
        return [...state.runningIds];
      case "list_groups":
        return [...state.groups];
      case "list_tags":
        return [...state.tags];
      case "list_profiles": {
        const filter = (args.filter ?? null) as ListProfilesFilter | null;
        return state.profiles.filter((p) => {
          if (filter?.group_id && p.group_id !== filter.group_id) return false;
          if (filter?.tag_id && !p.tag_ids.includes(filter.tag_id)) return false;
          if (
            filter?.search &&
            !p.name.toLowerCase().includes(filter.search.toLowerCase())
          ) {
            return false;
          }
          return true;
        });
      }
      case "get_profile_totp_codes": {
        totpCallIndex += 1;
        const profileIds = (args.profileIds as string[] | undefined) ?? [];
        if (overrides.onGetProfileTotpCodes) {
          return await overrides.onGetProfileTotpCodes(profileIds, totpCallIndex);
        }
        if (!state.vaultStatus.unlocked) {
          throw { code: "VAULT_LOCKED", params: {} };
        }
        return state.totpCodes.filter((c) => profileIds.includes(c.profile_id));
      }
      case "list_proxies":
        return [...state.proxies];
      case "check_all_proxies": {
        const reports: ProxyHealthReport[] = state.proxies.map((p) => ({
          proxy_id: p.id,
          exit_ip: p.last_exit_ip,
          country: p.last_country,
          city: p.last_city,
          timezone: p.last_timezone,
          latitude: p.last_latitude,
          longitude: p.last_longitude,
          latency_ms: p.last_latency_ms ?? 40,
          health_status: "ok",
          checked_at: NOW_MS,
        }));
        return reports;
      }
      case "list_extensions":
        return [...state.extensions];
      case "list_trash_profiles":
        return [...state.trash];
      case "list_installed_kernels":
        return [...state.kernels];
      case "get_settings":
        return { ...state.settings };
      case "update_settings": {
        const patch = (args.patch ?? {}) as UpdateSettingsPatch;
        if (patch.language) state.settings.language = patch.language;
        if (patch.theme) state.settings.theme = patch.theme;
        if (typeof patch.strict_proxy_mode === "boolean") {
          state.settings.strict_proxy_mode = patch.strict_proxy_mode;
        }
        if (patch.browser_window_mode) {
          state.settings.browser_window_mode = patch.browser_window_mode;
        }
        if (typeof patch.browser_window_width === "number") {
          state.settings.browser_window_width = patch.browser_window_width;
        }
        if (typeof patch.browser_window_height === "number") {
          state.settings.browser_window_height = patch.browser_window_height;
        }
        if (typeof patch.remember_window_geometry === "boolean") {
          state.settings.remember_window_geometry =
            patch.remember_window_geometry;
        }
        return { ...state.settings };
      }
      case "get_vault_status":
        return { ...state.vaultStatus };
      case "lock_vault": {
        state.vaultStatus = { ...state.vaultStatus, unlocked: false };
        if (overrides.emitVaultEventOnLock) {
          emitEvent(CFM_EVENTS.VAULT_STATUS_CHANGED, {
            mode: state.vaultStatus.mode,
            unlocked: false,
            portable_unprotected: state.vaultStatus.portable_unprotected,
            reason: "manual",
          });
        }
        return { ...state.vaultStatus };
      }
      case "unlock_vault": {
        const password = String(args.password ?? "");
        if (password !== "CorrectHorse99!") {
          throw { code: "INVALID_MASTER_PASSWORD", params: {} };
        }
        state.vaultStatus = { ...state.vaultStatus, unlocked: true };
        return { ...state.vaultStatus };
      }
      case "get_geoip_status":
        return { ...state.geoip };
      case "list_db_backups":
        return [...state.backups];
      case "inspect_storage_usage":
        return {
          kernels_bytes: 120_000_000,
          trash_bytes: 4_000_000,
          profiles_state_bytes: 40_000_000,
          profiles_safe_cache_bytes: 15_000_000,
          extensions_bytes: 2_000_000,
          logs_bytes: 500_000,
          total_bytes: 181_500_000,
        };
      case "inspect_profile_disk_usage":
        return {
          profile_id: String(args.profileId ?? ""),
          engine_kind: "camoufox",
          state_bytes: 20_000_000,
          safe_cache_bytes: 8_000_000,
          total_bytes: 28_000_000,
          estimated_entries_with_cache: 1200,
          estimated_entries_without_cache: 350,
        };
      case "confirm_app_exit":
      case "hide_app_to_tray":
        return null;
      default:
        throw {
          code: "VALIDATION_FAILED",
          params: { field: "cmd", reason: `unmocked_${cmd}` },
        };
    }
  };

  const w = window as unknown as Record<string, unknown>;
  const prevInternals = w.__TAURI_INTERNALS__;
  const prevEventInternals = w.__TAURI_EVENT_PLUGIN_INTERNALS__;

  w.__TAURI_INTERNALS__ = {
    invoke,
    transformCallback: (cb: (ev: { event: string; id: number; payload: unknown }) => void) => {
      const id = nextCallbackId++;
      callbacks.set(id, cb);
      return id;
    },
  };
  w.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
    unregisterListener: (_event: string, eventId: number) => {
      listeners.delete(eventId);
    },
  };

  const emitEvent = <K extends CfmEventChannel>(
    channel: K,
    payload: CfmEventPayloadMap[K]
  ) => {
    for (const entry of listeners.values()) {
      if (entry.event === channel) {
        entry.cb({ event: channel, id: entry.id, payload });
      }
    }
  };

  return {
    emit: emitEvent,
    hasListener(channel) {
      for (const entry of listeners.values()) {
        if (entry.event === channel) {
          return true;
        }
      }
      return false;
    },
    invokeLog,
    clipboardWrites,
    state,
    uninstall() {
      if (prevInternals === undefined) {
        delete w.__TAURI_INTERNALS__;
      } else {
        w.__TAURI_INTERNALS__ = prevInternals;
      }
      if (prevEventInternals === undefined) {
        delete w.__TAURI_EVENT_PLUGIN_INTERNALS__;
      } else {
        w.__TAURI_EVENT_PLUGIN_INTERNALS__ = prevEventInternals;
      }
    },
  };
}

function resetUiStore() {
  useUiStore.getState().clearToasts();
  useUiStore.getState().clearProfileFilters();
  useUiStore.getState().closeQuickCreateModal();
  useUiStore.getState().closeProfileDrawer();
  useUiStore.getState().closeCookieModal();
  useUiStore.getState().closeCloneModal();
  useUiStore.getState().closeExportImportModal();
  useUiStore.getState().closeLaunchPreflight();
  useUiStore.getState().setExitGuard(null);
  useUiStore.getState().setKernelDownload(null);
  useUiStore.getState().clearProxyBatchCheck();
  useUiStore.getState().setCrashedProfile(null);
  useUiStore.setState({
    activeNav: "profiles",
    activeSettingsSection: "general",
    sidebarExpanded: false,
    commandPaletteOpen: false,
    shortcutsDialogOpen: false,
    profilesViewMode: "grid",
    proxiesViewMode: "grid",
    flashingProfileIds: {},
    liveStatuses: {},
  });
  useUiStore.getState().setTheme("light");
}

function renderApp() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        gcTime: 0,
      },
      mutations: {
        retry: false,
      },
    },
  });

  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <TooltipProvider delayDuration={0}>
          <App />
        </TooltipProvider>
      </QueryClientProvider>
    ),
  };
}

describe("App end-to-end integration", () => {
  let harness: MockTauriHarness | null = null;

  beforeEach(async () => {
    vi.clearAllMocks();
    window.localStorage.clear();
    resetUiStore();
    await changeAppLanguage("en-US");
  });

  afterEach(() => {
    harness?.uninstall();
    harness = null;
    resetUiStore();
  });

  it("bootstraps into ProfilesView by default with a collapsible group sidebar, 2FA 1-click copy, and footer status bar", async () => {
    harness = createMockTauriHarness();
    renderApp();

    // ProfilesView loads by default with real profile row, proxy capsule, and 2FA code
    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();
    const row1 = await screen.findByTestId("profile-row-prof-1");
    expect(within(row1).getByText("Ads Account #01")).toBeInTheDocument();
    expect(within(row1).getByText("198.51.100.12")).toBeInTheDocument();

    // Live 2FA formatted digits rendered and 1-click copy works via clipboard plugin
    const totpBtn = await within(row1).findByTestId("totp-copy-button");
    expect(totpBtn).toHaveTextContent("482 910");
    fireEvent.click(totpBtn);

    await waitFor(() => {
      expect(harness!.clipboardWrites).toContain("482910");
    });
    expect(await screen.findByText("Copied")).toBeInTheDocument();

    // The floating navigation leaves the title bar draggable.
    const titlebar = screen.getByTestId("window-titlebar");
    expect(titlebar).toHaveAttribute("data-tauri-drag-region");
    expect(titlebar.className).toContain("h-[52px]");
    const navCapsule = screen.getByRole("navigation", {
      name: "Primary navigation",
    });
    expect(navCapsule).toHaveAttribute("data-testid", "studio-nav-capsule");
    expect(navCapsule).toHaveAttribute("data-tauri-drag-region");
    expect(screen.queryByTestId("sidebar-kernel-pill")).not.toBeInTheDocument();
    expect(screen.queryByRole("complementary")).not.toBeInTheDocument();
    const sidebar = screen.getByRole("navigation", { name: "Groups" });
    const groupTabs = within(sidebar).getByTestId("profiles-group-tabs");
    expect(within(groupTabs).getByText("Google Ads")).toBeInTheDocument();

    // Topbar brand home button returns cleanly to Profiles from Settings
    fireEvent.click(screen.getByTestId("titlebar-settings-btn"));
    expect(await screen.findByTestId("settings-view")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("brand-home-btn"));
    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();

    // Footer status bar
    expect(screen.getByTestId("footer-running-count")).toHaveTextContent(
      "Running: 0"
    );
    expect(screen.getByTestId("footer-runtime-mode")).toHaveTextContent(
      "Mode: Installed"
    );
    expect(screen.getByTestId("footer-shortcuts-btn")).toBeInTheDocument();
    expect(screen.getByTestId("footer-check-all-proxies")).toBeInTheDocument();
  });

  it("counts external profiles without adopting them and refreshes after natural exit", async () => {
    harness = createMockTauriHarness();
    const { state, invokeLog } = harness;
    state.profiles[0] = { ...state.profiles[0]!, runtime_status: "external_running" };
    state.profiles[1] = { ...state.profiles[1]!, runtime_status: "running" };
    state.runningIds = ["prof-2"]; // The supervisor can only stop its own window.
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    try {
      const { unmount } = renderApp();
      expect(await screen.findByTestId("external-running-prof-1")).toHaveTextContent("External");
      expect(screen.getByTestId("footer-running-count")).toHaveTextContent("Running: 2");
      const status = screen.getByRole("contentinfo");
      expect(within(status).getByTestId("profiles-running-dock")).toHaveTextContent("1 managed");
      expect(within(status).getByTestId("dock-stop-all")).toBeEnabled();
      expect(screen.getByTestId("stop-btn-prof-2")).toBeEnabled();
      fireEvent.keyDown(window, { key: "k", ctrlKey: true });
      const palette = await screen.findByTestId("command-palette");
      expect(await within(palette).findByText("Organic Store #02")).toBeInTheDocument();
      expect(within(palette).queryByText("Ads Account #01")).not.toBeInTheDocument();

      state.profiles[0] = { ...state.profiles[0]!, runtime_status: "idle" };
      await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
      expect(await screen.findByTestId("launch-btn-prof-1")).toBeEnabled();
      expect(screen.getByTestId("footer-running-count")).toHaveTextContent("Running: 1");
      expect(await within(palette).findByText("Ads Account #01")).toBeInTheDocument();
      const reads = () => invokeLog.filter(({ cmd }) => cmd === "list_profiles").length;
      const afterExit = reads();
      await act(async () => { await vi.advanceTimersByTimeAsync(10000); });
      expect(reads()).toBe(afterExit);
      unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("navigates cleanly across all 5 views via sidebar and supports group filtering", async () => {
    harness = createMockTauriHarness();
    renderApp();

    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();
    expect(screen.getByTestId("nav-active-bar-profiles")).toBeInTheDocument();

    // 1. Proxies view
    fireEvent.click(document.querySelector('[data-nav="proxies"]')!);
    expect(await screen.findByTestId("proxies-view")).toBeInTheDocument();
    expect(screen.getByTestId("nav-active-bar-proxies")).toBeInTheDocument();
    expect(await screen.findByTestId("proxy-row-proxy-us-1")).toBeInTheDocument();

    // 2. Extensions view
    fireEvent.click(document.querySelector('[data-nav="extensions"]')!);
    expect(await screen.findByTestId("extensions-view")).toBeInTheDocument();
    expect(await screen.findByText("Cookie Editor")).toBeInTheDocument();

    // 3. Trash view
    fireEvent.click(document.querySelector('[data-nav="trash"]')!);
    expect(await screen.findByTestId("trash-view")).toBeInTheDocument();
    expect(await screen.findByText("Old Archived Account")).toBeInTheDocument();

    // 4. Settings view -> Kernels tab shows active kernel version
    fireEvent.click(document.querySelector('[data-nav="settings"]')!);
    expect(await screen.findByTestId("settings-view")).toBeInTheDocument();
    expect(screen.getByTestId("nav-active-bar-settings")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("settings-nav-kernels"));
    expect(await screen.findByText("159.0-beta.43")).toBeInTheDocument();

    // 5. Navigating back to Profiles and clicking a sidebar group filters profiles
    fireEvent.click(document.querySelector('[data-nav="profiles"]')!);
    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("group-tab-grp-ads"));
    await waitFor(() => {
      expect(screen.getByTestId("profile-row-prof-1")).toBeInTheDocument();
      expect(screen.queryByTestId("profile-row-prof-2")).not.toBeInTheDocument();
    });
  });

  it("supports sidebar/footer shortcuts, theme persistence, and live proxy check progress", async () => {
    harness = createMockTauriHarness();
    renderApp();

    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();

    // Clicking topbar Settings gear opens Settings view cleanly
    fireEvent.click(screen.getByTestId("titlebar-settings-btn"));
    expect(await screen.findByTestId("settings-view")).toBeInTheDocument();

    // Clicking Footer Mode pill navigates to Settings -> General
    fireEvent.click(screen.getByTestId("footer-runtime-mode"));
    expect(useUiStore.getState().activeSettingsSection).toBe("general");

    // Cycling Theme in Studio topbar persists via update_settings and updates data-theme
    fireEvent.click(screen.getByTestId("theme-toggle-btn"));
    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe("dark");
      expect(
        harness!.invokeLog.some(
          (entry) =>
            entry.cmd === "update_settings" &&
            (entry.args.patch as UpdateSettingsPatch)?.theme === "dark"
        )
      ).toBe(true);
    });

    // Live proxy check progress via onigiri://proxy-check-progress updates footer & clears on completion
    act(() => {
      harness!.emit(CFM_EVENTS.PROXY_CHECK_PROGRESS, {
        batch_id: "batch-1",
        completed: 1,
        total: 2,
        proxy_id: "proxy-us-1",
        health_status: "ok",
        latency_ms: 35,
        exit_ip: "198.51.100.12",
        country: "US",
        city: "New York",
        timezone: "America/New_York",
      });
    });
    expect(screen.getByTestId("footer-check-all-proxies")).toHaveTextContent(
      "Checking 1/2"
    );

    act(() => {
      harness!.emit(CFM_EVENTS.PROXY_CHECK_PROGRESS, {
        batch_id: "batch-1",
        completed: 2,
        total: 2,
        proxy_id: "proxy-de-2",
        health_status: "ok",
        latency_ms: 90,
        exit_ip: "192.0.2.44",
        country: "DE",
        city: "Frankfurt",
        timezone: "Europe/Berlin",
      });
    });
    await waitFor(() => {
      expect(useUiStore.getState().proxyBatchCheck).toBeNull();
    });

    // Clicking Footer [Check All Proxies] triggers check_all_proxies IPC
    fireEvent.click(screen.getByTestId("footer-check-all-proxies"));
    await waitFor(() => {
      expect(
        harness!.invokeLog.some((entry) => entry.cmd === "check_all_proxies")
      ).toBe(true);
    });
  });

  it("locks UI immediately on onigiri://vault-status-changed (unlocked=false), hides content, purges TOTP cache, and unlocks again", async () => {
    harness = createMockTauriHarness({
      vaultStatus: {
        mode: "master_password",
        unlocked: true,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
    });
    const { queryClient } = renderApp();

    // Wait for ProfilesView + live TOTP code to be cached in React Query
    const row1 = await screen.findByTestId("profile-row-prof-1");
    expect(await within(row1).findByTestId("totp-copy-button")).toHaveTextContent(
      "482 910"
    );
    expect(
      queryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll }).length
    ).toBeGreaterThan(0);

    // Emit live vault-status-changed (idle lock)
    harness.state.vaultStatus = {
      ...harness.state.vaultStatus,
      unlocked: false,
    };
    act(() => {
      harness!.emit(CFM_EVENTS.VAULT_STATUS_CHANGED, {
        mode: "master_password",
        unlocked: false,
        portable_unprotected: false,
        reason: "idle_timeout",
      });
    });

    // UnlockGate blocks the entire UI; ProfilesView and 2FA DOM are unmounted
    expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
    expect(screen.queryByTestId("profiles-view")).not.toBeInTheDocument();
    expect(screen.queryByText("Ads Account #01")).not.toBeInTheDocument();
    expect(screen.queryByText("482 910")).not.toBeInTheDocument();

    // ZERO decrypted TOTP codes remain in React Query cache
    expect(
      queryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
    ).toHaveLength(0);

    // Idle lock toast is visible even while UnlockGate is active
    expect(
      await screen.findByText("Vault locked automatically due to inactivity.")
    ).toBeInTheDocument();

    // Unlock via UnlockGate restores ProfilesView cleanly
    const passwordInput = screen.getByLabelText("Master password");
    fireEvent.change(passwordInput, { target: { value: "CorrectHorse99!" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock" }));

    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();
    expect(screen.queryByTestId("unlock-gate")).not.toBeInTheDocument();
    expect(await screen.findByTestId("totp-copy-button")).toHaveTextContent(
      "482 910"
    );

    // Sidebar Lock button invokes lock_vault, transitions back to UnlockGate,
    // and leaves zero decrypted TOTP cache entries behind
    fireEvent.click(screen.getByTestId("lock-vault-btn"));
    expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
    expect(
      harness.invokeLog.some((entry) => entry.cmd === "lock_vault")
    ).toBe(true);
    expect(
      queryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
    ).toHaveLength(0);
  });

  it("purges TOTP cache even when get_profile_totp_codes is in-flight or ProfilesView re-renders during vault lock", async () => {
    let resolveInFlightTotp: ((entries: AccountTotpEntry[]) => void) | null =
      null;
    const inFlightTotpPromise = new Promise<AccountTotpEntry[]>((resolve) => {
      resolveInFlightTotp = resolve;
    });

    harness = createMockTauriHarness({
      vaultStatus: {
        mode: "master_password",
        unlocked: true,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
      onGetProfileTotpCodes: () => inFlightTotpPromise,
    });
    const prodQueryClient = createAppQueryClient();
    try {
      render(
        <QueryClientProvider client={prodQueryClient}>
          <TooltipProvider delayDuration={0}>
            <App />
          </TooltipProvider>
        </QueryClientProvider>
      );

      // ProfilesView mounts and fires an in-flight get_profile_totp_codes request
      expect(await screen.findByTestId("profile-row-prof-1")).toBeInTheDocument();
      await waitFor(() => {
        expect(
          harness!.invokeLog.some(
            (entry) => entry.cmd === "get_profile_totp_codes"
          )
        ).toBe(true);
      });
      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
          .length
      ).toBeGreaterThan(0);

      // Trigger a ProfilesView state update right before locking via Sidebar so
      // the mounted useQuery observer has pending render/effect work across lock
      const searchInput = screen.getByLabelText("Search");
      fireEvent.change(searchInput, { target: { value: "Ads" } });
      fireEvent.click(screen.getByTestId("lock-vault-btn"));

      expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
      expect(screen.queryByTestId("profiles-view")).not.toBeInTheDocument();
      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
      ).toHaveLength(0);

      // Late resolution of the cancelled in-flight TOTP IPC must never repopulate cache or UI
      await act(async () => {
        resolveInFlightTotp?.([
          {
            account_id: "acc-1",
            profile_id: "prof-1",
            code: "999888",
            remaining_seconds: 25,
            period: 30,
          },
        ]);
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(screen.getByTestId("unlock-gate")).toBeInTheDocument();
      expect(screen.queryByText("999 888")).not.toBeInTheDocument();
      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
      ).toHaveLength(0);
    } finally {
      prodQueryClient.clear();
    }
  });

  it("purges TOTP cache when VAULT_STATUS_CHANGED fires while ProfilesView's useBaseQuery observer is mounted", async () => {
    harness = createMockTauriHarness({
      vaultStatus: {
        mode: "master_password",
        unlocked: true,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
    });
    const prodQueryClient = createAppQueryClient();
    try {
      render(
        <QueryClientProvider client={prodQueryClient}>
          <TooltipProvider delayDuration={0}>
            <App />
          </TooltipProvider>
        </QueryClientProvider>
      );

      const row1 = await screen.findByTestId("profile-row-prof-1");
      expect(
        await within(row1).findByTestId("totp-copy-button")
      ).toHaveTextContent("482 910");

      // Emit VAULT_STATUS_CHANGED (which synchronously calls removeQueries and
      // schedules App's bootstrap re-render via TanStack Query's notifyManager
      // setTimeout(0)), then synchronously render ProfilesView inside that gap
      // before App unmounts it — deterministically reproducing the exact race
      // where a mounted useQuery observer rebuilds ["profileTotp", ...] in cache.
      // Using production createAppQueryClient() (default 5min gcTime instead of
      // test-only gcTime: 0) ensures GC cannot mask a leaked cache entry.
      harness.state.vaultStatus = {
        ...harness.state.vaultStatus,
        unlocked: false,
      };

      const consoleErrorSpy = vi
        .spyOn(console, "error")
        .mockImplementation(() => {});
      try {
        harness.emit(CFM_EVENTS.VAULT_STATUS_CHANGED, {
          mode: "master_password",
          unlocked: false,
          portable_unprotected: false,
          reason: "idle_timeout",
        });
        flushSync(() => {
          useUiStore.getState().setSearchQuery("Ads");
        });
      } finally {
        consoleErrorSpy.mockRestore();
      }

      expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
      expect(screen.queryByTestId("profiles-view")).not.toBeInTheDocument();
      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
      ).toHaveLength(0);
    } finally {
      prodQueryClient.clear();
    }
  });

  it("purges cached TOTP codes when locking via Settings -> Vault Security with production gcTime", async () => {
    harness = createMockTauriHarness({
      vaultStatus: {
        mode: "master_password",
        unlocked: true,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
    });
    const prodQueryClient = createAppQueryClient();
    try {
      render(
        <QueryClientProvider client={prodQueryClient}>
          <TooltipProvider delayDuration={0}>
            <App />
          </TooltipProvider>
        </QueryClientProvider>
      );

      // Populate TOTP cache in ProfilesView
      const row1 = await screen.findByTestId("profile-row-prof-1");
      expect(
        await within(row1).findByTestId("totp-copy-button")
      ).toHaveTextContent("482 910");
      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
          .length
      ).toBeGreaterThan(0);

      // Navigate to Settings -> Vault Security (TOTP entry stays cached under 5min gcTime)
      fireEvent.click(document.querySelector('[data-nav="settings"]')!);
      expect(await screen.findByTestId("settings-view")).toBeInTheDocument();
      fireEvent.click(screen.getByTestId("settings-nav-vault"));
      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
          .length
      ).toBeGreaterThan(0);

      // Click Lock Vault Now -> UnlockGate mounts and TOTP cache is completely purged
      fireEvent.click(await screen.findByTestId("vault-lock-now-btn"));
      expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
      expect(screen.queryByTestId("settings-view")).not.toBeInTheDocument();
      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
      ).toHaveLength(0);
    } finally {
      prodQueryClient.clear();
    }
  });

  it("cancels in-flight TOTP refetches silently without firing spurious post-lock get_profile_totp_codes IPCs", async () => {
    let resolveRefetchTotp: ((entries: AccountTotpEntry[]) => void) | null = null;
    const refetchTotpPromise = new Promise<AccountTotpEntry[]>((resolve) => {
      resolveRefetchTotp = resolve;
    });

    harness = createMockTauriHarness({
      vaultStatus: {
        mode: "master_password",
        unlocked: true,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
      onGetProfileTotpCodes: (_ids, callIndex) => {
        if (callIndex === 1) {
          return [
            {
              account_id: "acc-1",
              profile_id: "prof-1",
              code: "482910",
              remaining_seconds: 24,
              period: 30,
            },
          ];
        }
        if (callIndex === 2) {
          return refetchTotpPromise;
        }
        throw { code: "VAULT_LOCKED", params: {} };
      },
    });

    const prodQueryClient = createAppQueryClient();
    try {
      render(
        <QueryClientProvider client={prodQueryClient}>
          <TooltipProvider delayDuration={0}>
            <App />
          </TooltipProvider>
        </QueryClientProvider>
      );

      // Wait for cached TOTP data, then start an in-flight refetch so totpQuery
      // has both cached data and fetchStatus === "fetching" during lock.
      const row1 = await screen.findByTestId("profile-row-prof-1");
      expect(
        await within(row1).findByTestId("totp-copy-button")
      ).toHaveTextContent("482 910");

      void prodQueryClient.invalidateQueries({
        queryKey: queryKeys.profileTotpAll,
      });
      await waitFor(() => {
        expect(
          harness!.invokeLog.filter((e) => e.cmd === "get_profile_totp_codes")
        ).toHaveLength(2);
      });

      // Emit VAULT_STATUS_CHANGED(unlocked=false); silent cancel + batched bootstrap
      // update must unmount ProfilesView without triggering a 3rd TOTP IPC.
      harness.state.vaultStatus = {
        ...harness.state.vaultStatus,
        unlocked: false,
      };
      act(() => {
        harness!.emit(CFM_EVENTS.VAULT_STATUS_CHANGED, {
          mode: "master_password",
          unlocked: false,
          portable_unprotected: false,
          reason: "idle_timeout",
        });
      });

      expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
      await act(async () => {
        resolveRefetchTotp?.([
          {
            account_id: "acc-1",
            profile_id: "prof-1",
            code: "777888",
            remaining_seconds: 30,
            period: 30,
          },
        ]);
        await new Promise((resolve) => setTimeout(resolve, 20));
      });

      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
      ).toHaveLength(0);
      expect(
        harness.invokeLog.filter((e) => e.cmd === "get_profile_totp_codes")
      ).toHaveLength(2);
    } finally {
      prodQueryClient.clear();
    }
  });

  it("cancels stale in-flight initial get_app_bootstrap when VAULT_STATUS_CHANGED(unlocked=false) arrives first", async () => {
    let resolveInitialBootstrap: ((snapshot: AppBootstrap) => void) | null =
      null;
    let staleUnlockedBootstrap: AppBootstrap | null = null;

    harness = createMockTauriHarness({
      vaultStatus: {
        mode: "master_password",
        unlocked: true,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
      onGetAppBootstrap: (build, callIndex) => {
        if (callIndex === 1) {
          staleUnlockedBootstrap = build();
          return new Promise<AppBootstrap>((resolve) => {
            resolveInitialBootstrap = resolve;
          });
        }
        return build();
      },
    });

    const prodQueryClient = createAppQueryClient();
    try {
      render(
        <QueryClientProvider client={prodQueryClient}>
          <TooltipProvider delayDuration={0}>
            <App />
          </TooltipProvider>
        </QueryClientProvider>
      );

      await waitFor(() => {
        expect(
          harness!.invokeLog.some((e) => e.cmd === "get_app_bootstrap")
        ).toBe(true);
        expect(harness!.hasListener(CFM_EVENTS.VAULT_STATUS_CHANGED)).toBe(true);
      });

      // Backend locks vault and emits VAULT_STATUS_CHANGED while initial bootstrap is still pending
      harness.state.vaultStatus = {
        ...harness.state.vaultStatus,
        unlocked: false,
      };
      act(() => {
        harness!.emit(CFM_EVENTS.VAULT_STATUS_CHANGED, {
          mode: "master_password",
          unlocked: false,
          portable_unprotected: false,
          reason: "idle_timeout",
        });
      });

      // Stale pre-lock bootstrap #1 resolves late — must be discarded so UnlockGate stays enforced
      await act(async () => {
        resolveInitialBootstrap!(staleUnlockedBootstrap!);
        await new Promise((resolve) => setTimeout(resolve, 25));
      });

      expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
      expect(screen.queryByTestId("profiles-view")).not.toBeInTheDocument();
      expect(
        harness.invokeLog.filter((e) => e.cmd === "get_profile_totp_codes")
      ).toHaveLength(0);
      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
      ).toHaveLength(0);
    } finally {
      prodQueryClient.clear();
    }
  });

  it("handles React.StrictMode locked boot, unlock, TOTP rollover refetch, and real lock_vault event+return sequence cleanly", async () => {
    let resolveRollover: ((entries: AccountTotpEntry[]) => void) | null = null;
    harness = createMockTauriHarness({
      vaultStatus: {
        mode: "master_password",
        unlocked: false,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
      emitVaultEventOnLock: true,
      onGetProfileTotpCodes: (_ids, callIndex) => {
        if (callIndex === 1) {
          return [
            {
              account_id: "acc-1",
              profile_id: "prof-1",
              code: "482910",
              remaining_seconds: 1,
              period: 30,
            },
          ];
        }
        if (callIndex === 2) {
          return new Promise<AccountTotpEntry[]>((resolve) => {
            resolveRollover = resolve;
          });
        }
        throw { code: "VAULT_LOCKED", params: {} };
      },
    });

    const prodQueryClient = createAppQueryClient();
    try {
      render(
        <React.StrictMode>
          <QueryClientProvider client={prodQueryClient}>
            <TooltipProvider delayDuration={0}>
              <App />
            </TooltipProvider>
          </QueryClientProvider>
        </React.StrictMode>
      );

      // Locked boot mounts UnlockGate with zero TOTP calls
      expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
      expect(
        harness.invokeLog.filter((e) => e.cmd === "get_profile_totp_codes")
      ).toHaveLength(0);

      // Unlock -> ProfilesView loads TOTP with remaining_seconds=1
      fireEvent.change(screen.getByLabelText("Master password"), {
        target: { value: "CorrectHorse99!" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Unlock" }));

      const row1 = await screen.findByTestId("profile-row-prof-1");
      expect(
        await within(row1).findByTestId("totp-copy-button")
      ).toHaveTextContent("482 910");

      // Wait for ProfilesView's 1s rollover interval to fire imperative totpQuery.refetch()
      await waitFor(
        () => {
          expect(
            harness!.invokeLog.filter((e) => e.cmd === "get_profile_totp_codes")
              .length
          ).toBeGreaterThanOrEqual(2);
        },
        { timeout: 3000 }
      );
      const countBeforeLock = harness.invokeLog.filter(
        (e) => e.cmd === "get_profile_totp_codes"
      ).length;

      // Sidebar Lock triggers real backend order: emit VAULT_STATUS_CHANGED(manual) then return VaultStatus
      fireEvent.click(screen.getByTestId("lock-vault-btn"));
      expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();

      await act(async () => {
        resolveRollover?.([
          {
            account_id: "acc-1",
            profile_id: "prof-1",
            code: "555666",
            remaining_seconds: 30,
            period: 30,
          },
        ]);
        await new Promise((resolve) => setTimeout(resolve, 25));
      });

      expect(
        prodQueryClient.getQueriesData({ queryKey: queryKeys.profileTotpAll })
      ).toHaveLength(0);
      expect(
        harness.invokeLog.filter((e) => e.cmd === "get_profile_totp_codes")
      ).toHaveLength(countBeforeLock);
    } finally {
      prodQueryClient.clear();
    }
  });

  it.each([
    ["Quit completely", "confirm_app_exit"],
    ["Keep in background", "hide_app_to_tray"],
  ])("asks about dirty drafts before %s and never asks twice for one request", async (label, command) => {
    harness = createMockTauriHarness();
    renderApp();
    await screen.findByTestId("profiles-view");
    await waitFor(() => expect(harness!.hasListener(CFM_EVENTS.APP_CLOSE_REQUESTED)).toBe(true));
    let decide = (_allow: boolean) => {};
    const guard = vi.fn(() => new Promise<boolean>((resolve) => { decide = resolve; }));
    const unregister = registerBeforeAppExit(guard);
    const pressX = () => harness!.emit(CFM_EVENTS.APP_CLOSE_REQUESTED, {
      running_count: 0, running_profile_names: [], can_background: true,
    });
    try {
      act(() => { pressX(); pressX(); });
      expect(guard).toHaveBeenCalledTimes(1);
      expect(screen.queryByTestId("manager-exit-guard-dialog")).toBeNull();

      // Cancelling the editor's save prompt must not even offer to close the window.
      await act(async () => { decide(false); });
      expect(screen.queryByTestId("manager-exit-guard-dialog")).toBeNull();
      expect(harness.invokeLog.some((e) => ["confirm_app_exit", "hide_app_to_tray"].includes(e.cmd))).toBe(false);

      act(() => { pressX(); });
      await act(async () => { decide(true); });
      const choices = await screen.findByTestId("manager-exit-guard-dialog");
      act(() => { pressX(); }); // already choosing; do not reopen the editor prompt
      fireEvent.click(within(choices).getByRole("button", { name: label }));
      await waitFor(() => expect(harness!.invokeLog.filter((e) => e.cmd === command)).toHaveLength(1));
      expect(guard).toHaveBeenCalledTimes(2);
      if (command === "confirm_app_exit") {
        expect(harness.invokeLog.find((e) => e.cmd === command)?.args.stopRunning).toBe(true);
      }
    } finally {
      unregister();
    }
  });

  it("opens ManagerExitGuardDialog on live onigiri://app-close-requested event", async () => {
    harness = createMockTauriHarness();
    renderApp();

    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();

    act(() => {
      harness!.emit(CFM_EVENTS.APP_CLOSE_REQUESTED, {
        running_count: 2,
        can_background: true,
        running_profile_names: ["Ads Account #01", "Organic Store #02"],
      });
    });

    const dialog = await screen.findByTestId("manager-exit-guard-dialog");
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByText("Close the window?")).toBeInTheDocument();
    expect(within(dialog).getByText("Ads Account #01")).toBeInTheDocument();
    expect(within(dialog).getByText("Organic Store #02")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Keep in background" })).toBeInTheDocument();
  });

  it("displays warning toast on live onigiri://human-takeover-updated pending event", async () => {
    harness = createMockTauriHarness();
    renderApp();

    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();

    act(() => {
      harness!.emit(CFM_EVENTS.HUMAN_TAKEOVER_UPDATED, {
        pending_count: 1,
        takeover_id: "tk-live-1",
        profile_id: "p-1",
        profile_name: "Shopify Ops",
        status: "pending",
        reason: "captcha_required",
        timestamp: 1_765_000_005_000,
      });
    });

    expect(
      await screen.findByText(/Shopify Ops.*captcha_required/i)
    ).toBeInTheDocument();
  });

  it("displays localized UA-sync toast on live onigiri://kernel-ua-synced and crash banner on onigiri://profile-status-changed", async () => {
    harness = createMockTauriHarness();
    renderApp();

    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();

    const profilesCountBefore = harness.invokeLog.filter(
      (entry) => entry.cmd === "list_profiles"
    ).length;

    act(() => {
      harness!.emit(CFM_EVENTS.KERNEL_UA_SYNCED, {
        old_version: "158.0-beta.40",
        new_version: "159.0-beta.43",
        affected_profiles: 4,
      });
    });

    expect(
      await screen.findByText(
        "Default kernel set to 159.0-beta.43. Synced Firefox UA for 4 profile(s) without altering hardware."
      )
    ).toBeInTheDocument();

    // Verify profiles query was invalidated on UA sync
    await waitFor(() => {
      const profilesCountAfter = harness!.invokeLog.filter(
        (entry) => entry.cmd === "list_profiles"
      ).length;
      expect(profilesCountAfter).toBeGreaterThan(profilesCountBefore);
    });

    // Live crash event updates status, renders crash banner + localized PROCESS_CRASHED toast
    act(() => {
      harness!.emit(CFM_EVENTS.PROFILE_STATUS_CHANGED, {
        profile_id: "prof-1",
        status: "crashed",
        exit_code: 139,
        error: null,
        timestamp: NOW_MS,
      });
    });

    expect(await screen.findByTestId("profile-crash-banner")).toBeInTheDocument();
    expect(
      await screen.findByText(
        "Profile prof-1 exited unexpectedly (exit code 139). You can safely relaunch it."
      )
    ).toBeInTheDocument();
  });

  it("refetches fresh local backend profiles immediately on view switch using production createAppQueryClient", async () => {
    harness = createMockTauriHarness();
    const templateProfile = harness.state.profiles[0]!;
    harness.state.profiles = [];
    const prodQueryClient = createAppQueryClient();

    expect(prodQueryClient.getDefaultOptions().queries?.staleTime).toBe(0);

    render(
      <QueryClientProvider client={prodQueryClient}>
        <TooltipProvider delayDuration={0}>
          <App />
        </TooltipProvider>
      </QueryClientProvider>
    );

    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();
    expect(await screen.findByText("No profiles yet")).toBeInTheDocument();

    // Navigate away to Settings so ProfilesView unmounts
    fireEvent.click(document.querySelector('[data-nav="settings"]')!);
    expect(await screen.findByTestId("settings-view")).toBeInTheDocument();

    // Simulate an external/CLI profile creation while user is on Settings
    harness.state.profiles = [
      {
        ...templateProfile,
        id: "prof-journey",
        name: "JourneyAccount",
        has_totp: false,
      },
    ];

    // Switch back to Profiles: must refetch immediately rather than serving a 10s stale empty list
    fireEvent.click(document.querySelector('[data-nav="profiles"]')!);
    expect(await screen.findByText("JourneyAccount")).toBeInTheDocument();
  });

  it("keeps palette navigation out of Quick Create until the draft is closed", async () => {
    harness = createMockTauriHarness();
    renderApp();
    await screen.findByTestId("profiles-view");
    act(() => useUiStore.getState().openQuickCreateModal());
    const input = await screen.findByTestId("quick-create-name-input");
    fireEvent.change(input, { target: { value: "Unfinished batch" } });
    fireEvent.keyDown(input, { key: "k", ctrlKey: true });
    expect(useUiStore.getState().commandPaletteOpen).toBe(false);
    act(() => useUiStore.getState().setCommandPaletteOpen(true));
    expect(screen.queryByTestId("command-palette")).not.toBeInTheDocument();
    expect(input).toHaveValue("Unfinished batch");

    act(() => useUiStore.getState().closeQuickCreateModal());
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(await screen.findByTestId("command-palette")).toBeInTheDocument();
  });

  it("keeps Ctrl+K and title-bar commands out of an open editor, including account drafts", async () => {
    harness = createMockTauriHarness();
    const p = harness.state.profiles[0]!;
    vi.spyOn(api, "getProfileDetail").mockResolvedValue({
      profile: p, runtime_status: p.runtime_status, proxy: null,
      tags: [], accounts: [], extension_ids: [],
      fingerprint: {
        profile_id: p.id, engine_type: "camoufox", preset_id: p.preset_id, target_os: p.target_os,
        hardware: {
          preset_id: p.preset_id, target_os: p.target_os, os_version: "10.0",
          display_label: p.device_label, gpu_summary: p.gpu_summary, memory_gb: 16, properties: {},
        },
        network_policy: {
          auto_proxy_align: true, strict_proxy: null, timezone_override: null,
          locale_language_override: null, locale_region_override: null,
          geolocation_override: null, webrtc_ipv4_only: true,
        },
        custom_overrides: {}, pinned_at: NOW_MS, revision: 1, updated_at: NOW_MS,
      },
    });
    renderApp();
    const row = await screen.findByTestId("profile-row-prof-1");
    fireEvent.click(within(row).getByRole("button", { name: p.name }));
    const drawer = await screen.findByTestId("profile-drawer");
    const name = await within(drawer).findByDisplayValue(p.name);
    fireEvent.change(name, { target: { value: "Draft name" } });
    fireEvent.keyDown(name, { key: "k", ctrlKey: true });
    expect(screen.queryByTestId("command-palette")).not.toBeInTheDocument();
    expect(name).toHaveValue("Draft name");

    const tab = within(drawer).getByTestId("drawer-tab-accounts");
    fireEvent.mouseDown(tab, { button: 0 });
    fireEvent.click(tab);
    fireEvent.click(within(drawer).getByRole("button", { name: "Add Account" }));
    const service = within(drawer).getByLabelText(/^Service/);
    fireEvent.change(service, { target: { value: "Draft service" } });
    fireEvent.keyDown(service, { key: "k", ctrlKey: true });
    act(() => useUiStore.getState().setCommandPaletteOpen(true));
    expect(screen.queryByTestId("command-palette")).not.toBeInTheDocument();
    expect(service).toHaveValue("Draft service");
    expect(within(drawer).getByTestId("profile-draft-save-bar")).toHaveAttribute("data-dirty", "true");
    fireEvent.click(within(drawer).getByRole("button", { name: "Close" }));
    expect(await screen.findByText("Save your account changes?")).toBeInTheDocument();
    expect(harness.invokeLog.some(({ cmd }) => ["update_profile", "upsert_profile_account"].includes(cmd))).toBe(false);
  });

  it("renders a continuous desktop canvas, bundled SVG flags, and opens Ctrl+K CommandPalette only when unlocked", async () => {
    harness = createMockTauriHarness();
    renderApp();

    expect(await screen.findByTestId("profiles-view")).toBeInTheDocument();
    expect(await screen.findByText("Ads Account #01")).toBeInTheDocument();
    const page = screen.getByRole("main");
    expect(page.parentElement).toBe(screen.getByTestId("window-titlebar").parentElement);
    expect(page.parentElement).toBe(screen.getByRole("contentinfo").parentElement);
    await waitFor(() => {
      expect(document.querySelector('[data-country-flag="us"]')).not.toBeNull();
    });

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const input = await screen.findByTestId("command-palette-input");
    fireEvent.change(input, { target: { value: "Tokyo Night" } });
    fireEvent.click(await screen.findByRole("option", { name: /Tokyo Night/i }));

    await waitFor(() => {
      expect(document.documentElement.dataset.themePreset).toBe("tokyo-night");
      expect(screen.queryByTestId("command-palette")).not.toBeInTheDocument();
    });

    // Ctrl+/ opens single-source ShortcutsDialog when unlocked
    fireEvent.keyDown(window, { key: "/", ctrlKey: true });
    expect(await screen.findByTestId("shortcuts-dialog")).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "/", ctrlKey: true });
    await waitFor(() => {
      expect(screen.queryByTestId("shortcuts-dialog")).not.toBeInTheDocument();
    });

    // Lock vault (L-020): Ctrl+K, Ctrl+/, and titlebar trigger must not mount overlays
    harness.state.vaultStatus = {
      ...harness.state.vaultStatus,
      mode: "master_password",
      unlocked: false,
    };
    act(() => {
      harness!.emit(CFM_EVENTS.VAULT_STATUS_CHANGED, {
        mode: "master_password",
        unlocked: false,
        portable_unprotected: false,
        reason: "manual",
      });
    });
    expect(await screen.findByTestId("unlock-gate")).toBeInTheDocument();
    expect(screen.queryByTestId("titlebar-command-trigger")).not.toBeInTheDocument();

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(screen.queryByTestId("command-palette")).not.toBeInTheDocument();
    fireEvent.keyDown(window, { key: "/", ctrlKey: true });
    expect(screen.queryByTestId("shortcuts-dialog")).not.toBeInTheDocument();
  });

  it("renders cleanly without console errors when Tauri runtime is absent", () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      renderApp();
      expect(screen.getByTestId("desktop-runtime-standby")).toBeInTheDocument();
      expect(errorSpy).not.toHaveBeenCalled();
    } finally {
      errorSpy.mockRestore();
    }
  });
});
