import * as React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AppShell,
  CommandPalette,
  KernelOnboardingBanner,
  ManagerExitGuardDialog,
  MissingKernelDialog,
  UnlockGate,
  WindowTitleBar,
} from "@/components/layout";
import {
  Button,
  ProfileAvatar,
  ToastViewport,
  TooltipProvider,
} from "@/components/ui";
import { AvatarPickerPopover } from "@/features/profiles/AvatarPickerPopover";
import { SettingsView } from "@/features/settings";
import { changeAppLanguage } from "@/i18n";
import {
  api,
  type AppBootstrap,
  type AppSettings,
  type BackupInfo,
  type GeoIpStatus,
  type KernelRecord,
  type ProfileListItem,
  type RemoteKernelRelease,
  type VaultStatus,
} from "@/lib/api";
import { DEFAULT_BRAND } from "@/lib/brand";
import { registerBeforeAppExit } from "@/lib/beforeAppExit";
import { CfmAppError } from "@/lib/errors";
import * as platform from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

function createTestQueryClient() {
  return new QueryClient({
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
}

function renderWithProviders(ui: React.ReactElement) {
  const queryClient = createTestQueryClient();
  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <TooltipProvider delayDuration={0}>{ui}</TooltipProvider>
      </QueryClientProvider>
    ),
  };
}

function makeBootstrap(overrides: Partial<AppBootstrap> = {}): AppBootstrap {
  const defaultSettings: AppSettings = {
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
  };

  const defaultVault: VaultStatus = {
    mode: "seamless",
    unlocked: true,
    key_storage: "os_keyring",
    portable_unprotected: false,
    idle_lock_minutes: null,
  };

  const defaultGeoip: GeoIpStatus = {
    available: false,
    rel_path: null,
    file_size_bytes: null,
    database_type: null,
    build_epoch: null,
    ip_version: null,
  };

  return {
    brand: DEFAULT_BRAND,
    runtime_mode: "installed",
    data_root: "/home/tester/.local/share/Onigiri",
    vault_status: defaultVault,
    active_kernel: null,
    settings: defaultSettings,
    geoip_status: defaultGeoip,
    counts: {
      profiles: 2,
      running_profiles: 0,
      trash_profiles: 0,
      groups: 1,
      tags: 1,
      proxies: 2,
      extensions: 0,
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

const SAMPLE_KERNELS: KernelRecord[] = [
  {
    version: "v159.0-beta.43",
    firefox_major: 159,
    dir_rel_path: "kernels/camoufox-v159.0-beta.43",
    sha256: "abcdef1234567890abcdef1234567890",
    source: "github",
    ubo_rel_path: "kernels/camoufox-v159.0-beta.43/addons/UBO",
    is_active: true,
    installed_at: 1_764_000_000,
  },
  {
    version: "v158.0-beta.1",
    firefox_major: 158,
    dir_rel_path: "kernels/camoufox-v158.0-beta.1",
    sha256: "123456abcdef7890123456abcdef7890",
    source: "offline",
    ubo_rel_path: null,
    is_active: false,
    installed_at: 1_763_000_000,
  },
];

const SAMPLE_BACKUPS: BackupInfo[] = [
  {
    file_name: "manager-20261204-040000.db",
    rel_path: "db/backups/manager-20261204-040000.db",
    size_bytes: 262_144,
    created_at: 1_764_820_800,
  },
];

function mockDefaultSettingsApis(bootstrap: AppBootstrap) {
  vi.spyOn(api, "getSettings").mockResolvedValue(bootstrap.settings);
  vi.spyOn(api, "getVaultStatus").mockResolvedValue(bootstrap.vault_status);
  vi.spyOn(api, "getGeoipStatus").mockResolvedValue(bootstrap.geoip_status);
  vi.spyOn(api, "listInstalledKernels").mockResolvedValue(SAMPLE_KERNELS);
  vi.spyOn(api, "listProxies").mockResolvedValue([]);
  vi.spyOn(api, "listDbBackups").mockResolvedValue(SAMPLE_BACKUPS);
  vi.spyOn(api, "inspectStorageUsage").mockResolvedValue({
    kernels_bytes: 200_000_000,
    trash_bytes: 12_000_000,
    profiles_state_bytes: 80_000_000,
    profiles_safe_cache_bytes: 45_000_000,
    extensions_bytes: 5_000_000,
    logs_bytes: 1_000_000,
    total_bytes: 343_000_000,
  });
}

beforeEach(async () => {
  await changeAppLanguage("en-US");
  useUiStore.setState({
    activeNav: "settings",
    activeSettingsSection: "general",
    activeKernelEngineTab: "camoufox",
    theme: "light",
    themePreset: "default",
    commandPaletteOpen: false,
    kernelDownload: null,
    kernelDownloadEngine: null,
    missingKernelPrompt: null,
    exitGuard: null,
    toasts: [],
  });
  document.documentElement.dataset.theme = "light";
  document.documentElement.classList.remove("dark");
});

afterEach(async () => {
  useUiStore.getState().clearToasts();
  await changeAppLanguage("en-US");
});

describe("UnlockGate", () => {
  it("renders opaque lock overlay, submits password to unlockVault, and surfaces localized INVALID_MASTER_PASSWORD on failure", async () => {
    const onUnlocked = vi.fn();
    const unlockSpy = vi
      .spyOn(api, "unlockVault")
      .mockRejectedValueOnce(new CfmAppError("INVALID_MASTER_PASSWORD"))
      .mockResolvedValueOnce({
        mode: "master_password",
        unlocked: true,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      });

    renderWithProviders(<UnlockGate onUnlocked={onUnlocked} />);

    const gate = screen.getByTestId("unlock-gate");
    expect(gate).toHaveAttribute("role", "dialog");
    expect(gate).toHaveAttribute("aria-modal", "true");
    expect(screen.getByText("Vault Locked")).toBeInTheDocument();

    const input = screen.getByPlaceholderText("Master password");
    fireEvent.change(input, { target: { value: "wrong-pass" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Incorrect master password. Check your password and try again."
    );
    expect(unlockSpy).toHaveBeenNthCalledWith(1, "wrong-pass");
    expect(onUnlocked).not.toHaveBeenCalled();

    fireEvent.change(input, { target: { value: "correct-master-pass" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock" }));

    await waitFor(() => {
      expect(onUnlocked).toHaveBeenCalledTimes(1);
    });
    expect(unlockSpy).toHaveBeenNthCalledWith(2, "correct-master-pass");
    expect(onUnlocked).toHaveBeenCalledWith(
      expect.objectContaining({ mode: "master_password", unlocked: true })
    );
  });
});

describe("ManagerExitGuardDialog", () => {
  it.each([0, 2])("offers Windows close choices for %i running browsers; Cancel never hides or exits", async (count) => {
    const onClose = vi.fn();
    const hide = vi.spyOn(api, "hideAppToTray").mockResolvedValue(undefined);
    const quit = vi.spyOn(api, "confirmAppExit").mockResolvedValue(undefined);
    renderWithProviders(<ManagerExitGuardDialog payload={{
      can_background: true, running_count: count, running_profile_names: [],
    }} onClose={onClose} />);
    expect(screen.getByRole("button", { name: "Keep in background" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Quit completely" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Detach & Exit anyway" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalledOnce();
    expect(hide).not.toHaveBeenCalled();
    expect(quit).not.toHaveBeenCalled();
  });

  it("does not render a blank details section when no browsers are running", () => {
    renderWithProviders(
      <ManagerExitGuardDialog payload={{
        can_background: true, running_count: 0, running_profile_names: [],
      }} />
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.queryByTestId("exit-guard-details")).not.toBeInTheDocument();
  });

  it("only hides on background and leaves the manager visible on tray failure", async () => {
    const hide = vi.spyOn(api, "hideAppToTray")
      .mockRejectedValueOnce(new Error("tray unavailable")).mockResolvedValue(undefined);
    const quit = vi.spyOn(api, "confirmAppExit").mockResolvedValue(undefined);
    const onClose = vi.fn();
    const guard = vi.fn().mockResolvedValue(false);
    const unregister = registerBeforeAppExit(guard);
    try {
      renderWithProviders(<ManagerExitGuardDialog payload={{
        can_background: true, running_count: 0, running_profile_names: [],
      }} onClose={onClose} />);
      fireEvent.click(screen.getByRole("button", { name: "Keep in background" }));
      expect(await screen.findByRole("alert")).toHaveTextContent("still open");
      expect(onClose).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole("button", { name: "Keep in background" }));
      await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
      expect(hide).toHaveBeenCalledWith("Show window", "Quit…");
      expect(guard).not.toHaveBeenCalled();
      expect(quit).not.toHaveBeenCalled();
    } finally {
      unregister();
    }
  });

  it("lists running profile names, shows Kill-Switch warning, and calls confirmAppExit(true/false)", async () => {
    const confirmExitSpy = vi
      .spyOn(api, "confirmAppExit")
      .mockResolvedValue(undefined);
    const onClose = vi.fn();

    renderWithProviders(
      <ManagerExitGuardDialog
        payload={{
          running_count: 2,
          can_background: false,
          running_profile_names: ["Personal Gmail", "Ads Manager #02"],
        }}
        onClose={onClose}
      />
    );

    expect(screen.getByText("Active Browsers Running")).toBeInTheDocument();
    expect(screen.getByText("Personal Gmail")).toBeInTheDocument();
    expect(screen.getByText("Ads Manager #02")).toBeInTheDocument();
    expect(screen.getByText(/Kill-Switch/i)).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Stop all browsers & Exit" })
    );
    await waitFor(() => {
      expect(confirmExitSpy).toHaveBeenCalledWith(true);
    });

    confirmExitSpy.mockClear();
    fireEvent.click(
      screen.getByRole("button", { name: "Detach & Exit anyway" })
    );
    await waitFor(() => {
      expect(confirmExitSpy).toHaveBeenCalledWith(false);
    });
  });
});

describe("KernelOnboardingBanner", () => {
  it("renders when activeKernel is null, triggers download/import/settings actions, and shows live progress with cancel", async () => {
    const release: RemoteKernelRelease = {
      tag_name: "v159.0-beta.43",
      version: "v159.0-beta.43",
      firefox_major: 159,
      prerelease: true,
      published_at: "2026-12-01T00:00:00Z",
      asset_name: "camoufox-159.0-beta.43-lin.x86_64.zip",
      download_url: "https://example.invalid/camoufox.zip",
      size_bytes: 120_000_000,
      sha256: "abcdef1234567890",
      interface_version: 2,
      manifest: null,
    };

    const fetchSpy = vi
      .spyOn(api, "fetchRemoteKernels")
      .mockResolvedValue([release]);
    const downloadSpy = vi
      .spyOn(api, "downloadKernel")
      .mockResolvedValue(SAMPLE_KERNELS[0]);
    const pickSpy = vi
      .spyOn(platform, "pickOpenFile")
      .mockResolvedValue("/tmp/camoufox-offline.zip");
    const importSpy = vi
      .spyOn(api, "importOfflineKernel")
      .mockResolvedValue(SAMPLE_KERNELS[1]);
    const cancelSpy = vi
      .spyOn(api, "cancelKernelDownload")
      .mockResolvedValue(true);

    const { rerender } = renderWithProviders(
      <KernelOnboardingBanner activeKernel={null} />
    );

    expect(
      screen.getByText("No Camoucat kernel installed")
    ).toBeInTheDocument();

    // Navigate to Settings -> Kernels
    useUiStore.setState({ activeNav: "profiles", activeSettingsSection: "general" });
    fireEvent.click(screen.getByRole("button", { name: "Mirror / Proxy" }));
    expect(useUiStore.getState().activeNav).toBe("settings");
    expect(useUiStore.getState().activeSettingsSection).toBe("kernels");

    // Import .zip
    fireEvent.click(screen.getByRole("button", { name: "Import kernel (.zip)" }));
    await waitFor(() => {
      expect(pickSpy).toHaveBeenCalledTimes(1);
      expect(importSpy).toHaveBeenCalledWith("/tmp/camoufox-offline.zip");
    });

    // Download latest
    fireEvent.click(screen.getByRole("button", { name: "Download Latest" }));
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(null, null);
      expect(downloadSpy).toHaveBeenCalledWith("v159.0-beta.43", null, null);
    });

    // Live download progress & cancel
    useUiStore.getState().setKernelDownload({
      version: "v159.0-beta.43",
      phase: "downloading",
      downloaded_bytes: 50 * 1024 * 1024,
      total_bytes: 100 * 1024 * 1024,
      speed_bps: 10 * 1024 * 1024,
      error: null,
    });

    await waitFor(() => {
      expect(
        screen.getByText("Installing Camoucat v159.0-beta.43")
      ).toBeInTheDocument();
      expect(screen.getByText(/50\.0 MB/)).toBeInTheDocument();
      expect(screen.getByText(/50%/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(cancelSpy).toHaveBeenCalledWith("v159.0-beta.43");
      expect(useUiStore.getState().kernelDownload).toBeNull();
    });

    // Hidden when kernel is installed and no download is active
    const qc = createTestQueryClient();
    rerender(
      <QueryClientProvider client={qc}>
        <TooltipProvider delayDuration={0}>
          <KernelOnboardingBanner activeKernel={SAMPLE_KERNELS[0]} />
        </TooltipProvider>
      </QueryClientProvider>
    );
    expect(
      screen.queryByTestId("kernel-onboarding-banner")
    ).not.toBeInTheDocument();
  });

  it("supports Chromium download when empty and skips redirect on Tauri picker cancel", async () => {
    const chromiumRelease: RemoteKernelRelease = {
      tag_name: "v0.5.1",
      version: "apostate-155.0.8059.31-v0.5.1",
      firefox_major: 155,
      chromium_version: "155.0.8059.31",
      engine_kind: "chromium",
      dialect: "apostate",
      source_repo: "heretic-tech/apostate",
      archive_format: "zip",
      asset_name: "apostate-win64.zip",
      download_url: "https://example.invalid/apostate.zip",
      size_bytes: 190_000_000,
      sha256: "deadbeef".repeat(8),
      interface_version: 1,
      manifest: null,
      published_at: "2026-10-05T10:00:00Z",
      prerelease: false,
    };
    const installedChromium: KernelRecord = {
      ...SAMPLE_KERNELS[0],
      version: chromiumRelease.version,
      engine_kind: "chromium",
      dialect: "apostate",
      source_repo: "heretic-tech/apostate",
    };

    const fetchSpy = vi
      .spyOn(api, "fetchRemoteKernels")
      .mockResolvedValue([chromiumRelease]);
    const downloadSpy = vi
      .spyOn(api, "downloadKernel")
      .mockResolvedValue(installedChromium);
    const pickSpy = vi
      .spyOn(platform, "pickOpenFile")
      .mockResolvedValue(null);
    const tauriSpy = vi
      .spyOn(platform, "isTauriInvokeAvailable")
      .mockReturnValue(true);

    useUiStore.setState({
      activeNav: "profiles",
      activeSettingsSection: "general",
      activeKernelEngineTab: "camoufox",
    });

    renderWithProviders(<KernelOnboardingBanner activeKernel={null} />);

    fireEvent.click(screen.getByTestId("onboarding-engine-chromium"));
    expect(screen.getByText("No Chromium kernel installed")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Download Chromium" }));

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        null,
        null,
        "chromium",
        "heretic-tech/apostate"
      );
      expect(downloadSpy).toHaveBeenCalledWith(
        "apostate-155.0.8059.31-v0.5.1",
        null,
        null,
        "chromium",
        "heretic-tech/apostate"
      );
    });

    // Cancelled native file picker inside Tauri must stay on current view
    fireEvent.click(
      screen.getByRole("button", { name: "Import kernel (.zip / .tar.zst)" })
    );
    await waitFor(() => {
      expect(pickSpy).toHaveBeenCalledTimes(1);
    });
    expect(useUiStore.getState().activeNav).toBe("profiles");

    // Browser fallback (non-Tauri) navigates straight to Chromium kernels tab
    tauriSpy.mockReturnValue(false);
    fireEvent.click(
      screen.getByRole("button", { name: "Import kernel (.zip / .tar.zst)" })
    );
    await waitFor(() => {
      expect(useUiStore.getState().activeNav).toBe("settings");
      expect(useUiStore.getState().activeSettingsSection).toBe("kernels");
      expect(useUiStore.getState().activeKernelEngineTab).toBe("chromium");
    });
  });
});

describe("MissingKernelDialog", () => {
  it("performs no fetch on open, downloads explicitly, deep-links, and switches to default", async () => {
    const chromiumRelease: RemoteKernelRelease = {
      tag_name: "v0.5.1",
      version: "apostate-155.0.8059.31-v0.5.1",
      firefox_major: 155,
      chromium_version: "155.0.8059.31",
      engine_kind: "chromium",
      dialect: "apostate",
      source_repo: "heretic-tech/apostate",
      archive_format: "zip",
      asset_name: "apostate-win64.zip",
      download_url: "https://example.invalid/apostate.zip",
      size_bytes: 190_000_000,
      sha256: "c0ffee".padEnd(64, "0"),
      interface_version: 1,
      manifest: null,
      published_at: "2026-10-05T10:00:00Z",
      prerelease: false,
    };
    const installedChromium: KernelRecord = {
      ...SAMPLE_KERNELS[0],
      version: chromiumRelease.version,
      engine_kind: "chromium",
      dialect: "apostate",
      source_repo: "heretic-tech/apostate",
    };

    const fetchSpy = vi
      .spyOn(api, "fetchRemoteKernels")
      .mockResolvedValue([chromiumRelease]);
    const downloadSpy = vi
      .spyOn(api, "downloadKernel")
      .mockResolvedValue(installedChromium);
    const updateProfileSpy = vi
      .spyOn(api, "updateProfile")
      .mockResolvedValue(
        {} as Awaited<ReturnType<typeof api.updateProfile>>
      );

    const bootstrap = makeBootstrap({
      active_kernel: SAMPLE_KERNELS[0],
      active_chromium_kernel: null,
    });

    useUiStore.setState({
      activeNav: "profiles",
      activeSettingsSection: "general",
      activeKernelEngineTab: "camoufox",
      missingKernelPrompt: {
        engine: "chromium",
        profileId: "prof-cr",
        profileName: "Shop CR",
        errorCode: "KERNEL_NOT_INSTALLED",
        missingVersion: null,
      },
    });

    renderWithProviders(<MissingKernelDialog bootstrap={bootstrap} />);

    const dialog = await screen.findByTestId("missing-kernel-dialog");
    expect(dialog).toHaveTextContent("heretic-tech/apostate");
    expect(dialog).toHaveTextContent("GPL-3.0");
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(downloadSpy).not.toHaveBeenCalled();

    // Open Kernel Settings deep-links straight to the Chromium tab
    fireEvent.click(screen.getByTestId("missing-kernel-open-settings-btn"));
    expect(useUiStore.getState().missingKernelPrompt).toBeNull();
    expect(useUiStore.getState().activeNav).toBe("settings");
    expect(useUiStore.getState().activeSettingsSection).toBe("kernels");
    expect(useUiStore.getState().activeKernelEngineTab).toBe("chromium");

    // Explicit download button fetches & downloads Chromium release
    useUiStore.getState().openMissingKernelPrompt({
      engine: "chromium",
      profileId: "prof-cr",
      profileName: "Shop CR",
      errorCode: "KERNEL_NOT_INSTALLED",
      missingVersion: null,
    });
    const downloadBtn = await screen.findByTestId("missing-kernel-download-btn");
    fireEvent.click(downloadBtn);

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        null,
        null,
        "chromium",
        "heretic-tech/apostate"
      );
      expect(downloadSpy).toHaveBeenCalledWith(
        "apostate-155.0.8059.31-v0.5.1",
        null,
        null,
        "chromium",
        "heretic-tech/apostate"
      );
      expect(useUiStore.getState().kernelDownload).toBeNull();
    });
    expect(useUiStore.getState().missingKernelPrompt).toBeNull();

    // Pinned KERNEL_NOT_FOUND with installed default exposes Switch to Default
    useUiStore.getState().openMissingKernelPrompt({
      engine: "camoufox",
      profileId: "prof-fx",
      profileName: "Main FX",
      errorCode: "KERNEL_NOT_FOUND",
      missingVersion: "v157.0-beta.1",
    });
    const useDefaultBtn = await screen.findByTestId(
      "missing-kernel-use-default-btn"
    );
    expect(useDefaultBtn).toHaveTextContent("v159.0-beta.43");
    fireEvent.click(useDefaultBtn);

    await waitFor(() => {
      expect(updateProfileSpy).toHaveBeenCalledWith("prof-fx", {
        kernel_version: null,
      });
      expect(useUiStore.getState().missingKernelPrompt).toBeNull();
    });
  });
});

describe("SettingsView", () => {
  it("labels avatar previews for screen readers without rendering captions or design dimensions", () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    const styles = within(screen.getByTestId("settings-avatar-style-switcher")).getAllByRole("radio");
    expect(styles).toHaveLength(5);
    const labels = styles.map((option) => {
      const label = option.getAttribute("aria-label");
      expect(label).toBeTruthy();
      expect(option).toHaveAccessibleName(label!);
      expect(option).not.toHaveTextContent(label!);
      expect(option.querySelectorAll("[data-avatar-kind]")).toHaveLength(3);
      return label;
    });
    expect(new Set(labels).size).toBe(styles.length);
    expect(screen.getByTestId("settings-avatar-shape-switcher")).not.toHaveTextContent(/\d+\s*px/i);
  });

  it("hot-switches language live without reload and switches theme on documentElement", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    const updateSettingsSpy = vi
      .spyOn(api, "updateSettings")
      .mockImplementation(async (patch) => ({
        ...bootstrap.settings,
        ...(patch.language ? { language: patch.language } : {}),
        ...(patch.theme ? { theme: patch.theme } : {}),
      }));

    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "Settings"
    );
    expect(
      screen.getByRole("heading", { name: "General & Appearance" })
    ).toBeInTheDocument();

    // Click visual Language card for zh-CN
    fireEvent.click(screen.getByTestId("settings-language-option-zh-CN"));

    await waitFor(() => {
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
        "设置"
      );
      expect(
        screen.getByRole("heading", { name: "常规与外观" })
      ).toBeInTheDocument();
      expect(document.documentElement.lang).toBe("zh-CN");
    });
    expect(updateSettingsSpy).toHaveBeenCalledWith({ language: "zh-CN" });

    // Switch theme preview cards to dark and back to light
    fireEvent.click(screen.getByTestId("settings-theme-dark"));
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    await waitFor(() => {
      expect(updateSettingsSpy).toHaveBeenCalledWith({ theme: "dark" });
    });

    fireEvent.click(screen.getByTestId("settings-theme-light"));
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);

    // Switch UI DPI scale preset (110% default -> 125% -> 100%) and test continuous slider/input
    fireEvent.click(screen.getByTestId("settings-scale-125"));
    expect(useUiStore.getState().uiScale).toBe(1.25);
    expect(document.documentElement.dataset.uiScale).toBe("1.25");

    const scaleSlider = screen.getByTestId("settings-scale-slider");
    fireEvent.pointerDown(scaleSlider);
    fireEvent.change(scaleSlider, { target: { value: "163" } });
    // Dragging previews without applying zoom mid-drag (prevents slider jumping under cursor)
    expect(useUiStore.getState().uiScale).toBe(1.25);
    fireEvent.pointerUp(scaleSlider);
    expect(useUiStore.getState().uiScale).toBe(1.63);
    expect(document.documentElement.dataset.uiScale).toBe("1.63");

    const scaleInput = screen.getByTestId("settings-scale-input");
    fireEvent.change(scaleInput, { target: { value: "240" } });
    fireEvent.keyDown(scaleInput, { key: "Enter" });
    expect(useUiStore.getState().uiScale).toBe(2);

    fireEvent.click(screen.getByTestId("settings-scale-reset"));
    expect(useUiStore.getState().uiScale).toBe(1.1);

    fireEvent.click(screen.getByTestId("settings-scale-100"));
    expect(useUiStore.getState().uiScale).toBe(1);
    expect(document.documentElement.dataset.uiScale).toBe("1");

    // Switch default profile avatar style & shape (defaults: onigiri + squircle)
    expect(useUiStore.getState().profileAvatarStyle).toBe("onigiri");
    expect(useUiStore.getState().profileAvatarShape).toBe("squircle");
    fireEvent.click(screen.getByTestId("settings-avatar-style-orb"));
    expect(useUiStore.getState().profileAvatarStyle).toBe("orb");
    fireEvent.click(screen.getByTestId("settings-avatar-shape-circle"));
    expect(useUiStore.getState().profileAvatarShape).toBe("circle");
    fireEvent.click(screen.getByTestId("settings-avatar-style-onigiri"));
    fireEvent.click(screen.getByTestId("settings-avatar-shape-squircle"));

    // Live cross-section search finds Avatar under General & Backups without manual tab clicks
    const searchInput = screen.getByTestId("settings-search-input");
    fireEvent.change(searchInput, { target: { value: "avatar" } });
    expect(screen.getByTestId("settings-section-general")).toBeInTheDocument();
    fireEvent.change(searchInput, { target: { value: "backup" } });
    expect(screen.getByTestId("settings-section-backups")).toBeInTheDocument();
    expect(
      screen.queryByTestId("settings-section-general")
    ).not.toBeInTheDocument();
  });

  it("shows amber Portable unprotected banner and file_fallback notice when applicable, and supports Master Password enable/lock", async () => {
    const portableBootstrap = makeBootstrap({
      runtime_mode: "portable",
      vault_status: {
        mode: "seamless",
        unlocked: true,
        key_storage: "file_fallback",
        portable_unprotected: true,
        idle_lock_minutes: null,
      },
    });
    mockDefaultSettingsApis(portableBootstrap);

    const enabledStatus: VaultStatus = {
      mode: "master_password",
      unlocked: true,
      key_storage: "master_password",
      portable_unprotected: false,
      idle_lock_minutes: null,
    };
    const lockedStatus: VaultStatus = {
      ...enabledStatus,
      unlocked: false,
    };

    const enableSpy = vi
      .spyOn(api, "enableMasterPassword")
      .mockResolvedValue(enabledStatus);
    const lockSpy = vi.spyOn(api, "lockVault").mockResolvedValue(lockedStatus);

    renderWithProviders(<SettingsView bootstrap={portableBootstrap} />);
    fireEvent.click(screen.getByTestId("settings-nav-vault"));

    // Portable unprotected amber warning banner
    const banner = screen.getByTestId("portable-unprotected-banner");
    expect(banner).toBeInTheDocument();
    expect(banner.className).toContain("bg-status-warn-bg");
    expect(banner.className).toContain("border-status-warn-border");
    expect(banner).toHaveTextContent("Portable vault is unprotected");

    // File fallback notice
    expect(
      screen.getByTestId("vault-file-fallback-notice")
    ).toBeInTheDocument();

    // Open Enable Master Password form & verify mismatch guard
    fireEvent.click(screen.getByTestId("vault-enable-master-btn"));
    const form = screen.getByTestId("vault-enable-form");
    const newInput = within(form).getByLabelText("New Master Password");
    const confirmInput = within(form).getByLabelText("Confirm New Password");

    fireEvent.change(newInput, { target: { value: "StrongVault#2026" } });
    fireEvent.change(confirmInput, { target: { value: "DifferentPass" } });
    fireEvent.submit(form);

    expect(within(form).getByRole("alert")).toHaveTextContent(
      "Passwords do not match."
    );
    expect(enableSpy).not.toHaveBeenCalled();

    // Submit matching password -> transitions to master_password mode
    vi.spyOn(api, "getVaultStatus").mockResolvedValue(enabledStatus);
    fireEvent.change(confirmInput, { target: { value: "StrongVault#2026" } });
    fireEvent.submit(form);

    await waitFor(() => {
      expect(enableSpy).toHaveBeenCalledWith("StrongVault#2026");
    });

    // Now Lock Vault Now button should be available
    const lockBtn = await screen.findByTestId("vault-lock-now-btn");
    fireEvent.click(lockBtn);
    await waitFor(() => {
      expect(lockSpy).toHaveBeenCalledTimes(1);
    });
  });

  it("handles Strict Proxy toggle, Kernels active switch & delete KERNEL_IN_USE, canonical mirror config, GeoIP status, SQLite Backup Now, and About links", async () => {
    const bootstrap = makeBootstrap({
      geoip_status: {
        available: true,
        rel_path: "geoip/geoip.mmdb",
        file_size_bytes: 64 * 1024 * 1024,
        database_type: "GeoLite2-City",
        build_epoch: 1_764_000_000,
        ip_version: 6,
      },
    });
    mockDefaultSettingsApis(bootstrap);

    const updateSettingsSpy = vi
      .spyOn(api, "updateSettings")
      .mockImplementation(async (patch) => ({
        ...bootstrap.settings,
        strict_proxy_mode:
          patch.strict_proxy_mode ?? bootstrap.settings.strict_proxy_mode,
        kernel_mirror_url:
          patch.kernel_mirror_url !== undefined
            ? patch.kernel_mirror_url
            : bootstrap.settings.kernel_mirror_url,
      }));
    const setActiveSpy = vi
      .spyOn(api, "setActiveKernel")
      .mockResolvedValue({
        old_version: "v159.0-beta.43",
        new_version: "v158.0-beta.1",
        affected_profiles: 4,
      });
    const deleteKernelSpy = vi
      .spyOn(api, "deleteKernel")
      .mockRejectedValueOnce(
        new CfmAppError("KERNEL_IN_USE", {
          version: "v159.0-beta.43",
          count: "2",
        })
      );
    const createBackupSpy = vi
      .spyOn(api, "createDbBackupNow")
      .mockResolvedValue({
        file_name: "manager-20261204-051500.db",
        rel_path: "db/backups/manager-20261204-051500.db",
        size_bytes: 270_000,
        created_at: 1_764_825_300,
      });
    const revealSpy = vi
      .spyOn(platform, "revealPathInFileManager")
      .mockResolvedValue(true);
    const openUrlSpy = vi
      .spyOn(platform, "openExternalUrl")
      .mockResolvedValue(true);

    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    // 1. General tab: App name, repository link & Data Root Reveal
    const aboutSection = screen.getByTestId("settings-about-section");
    expect(aboutSection).toHaveTextContent(/^Onigiri\s*GitHub$/);
    expect(screen.getByTestId("settings-data-root")).toHaveTextContent(
      bootstrap.data_root
    );

    fireEvent.click(screen.getByTestId("settings-reveal-data-root"));
    expect(revealSpy).toHaveBeenCalledWith(bootstrap.data_root);

    fireEvent.click(screen.getByTestId("settings-open-repo"));
    expect(openUrlSpy).toHaveBeenCalledWith(DEFAULT_BRAND.repository_url);

    // 2. Network & GeoIP tab: Strict Proxy switch + GeoIP .mmdb status
    fireEvent.click(screen.getByTestId("settings-nav-network"));
    fireEvent.click(screen.getByTestId("settings-strict-proxy-switch"));
    await waitFor(() => {
      expect(updateSettingsSpy).toHaveBeenCalledWith({
        strict_proxy_mode: true,
      });
    });

    const geoipBlock = screen.getByTestId("settings-geoip-block");
    expect(geoipBlock).toHaveTextContent("Local geoip.mmdb");
    expect(geoipBlock).toHaveTextContent("64.0 MB");
    expect(geoipBlock).toHaveTextContent("geoip/geoip.mmdb");
    expect(geoipBlock).toHaveTextContent("GeoLite2-City");

    // 3. Kernels tab: Mirror URL canonical patch key, default switch & delete KERNEL_IN_USE
    fireEvent.click(screen.getByTestId("settings-nav-kernels"));
    expect(
      screen.queryByTestId("settings-kernel-mirror-input")
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("settings-kernel-advanced-toggle"));
    const mirrorInput = screen.getByTestId("settings-kernel-mirror-input");
    fireEvent.change(mirrorInput, {
      target: { value: "https://mirror.example.com/camoufox" },
    });
    fireEvent.click(screen.getByTestId("settings-save-kernel-config"));
    await waitFor(() => {
      expect(updateSettingsSpy).toHaveBeenCalledWith({
        kernel_mirror_url: "https://mirror.example.com/camoufox",
      });
    });

    const activeRow = await screen.findByTestId(
      "installed-kernel-row-v159.0-beta.43"
    );
    expect(activeRow).toHaveTextContent("Default");
    const setActiveBtn = await screen.findByTestId(
      "kernel-set-active-v158.0-beta.1"
    );
    expect(setActiveBtn).toHaveTextContent("Set as Default");
    fireEvent.click(setActiveBtn);
    await waitFor(() => {
      expect(setActiveSpy).toHaveBeenCalledWith("v158.0-beta.1");
      const toasts = useUiStore.getState().toasts;
      expect(
        toasts.some(
          (toast) =>
            toast.message.includes("v158.0-beta.1") &&
            toast.message.includes("4")
        )
      ).toBe(true);
    });

    fireEvent.click(screen.getByTestId("kernel-delete-v159.0-beta.43"));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => {
      expect(deleteKernelSpy).toHaveBeenCalledWith("v159.0-beta.43");
      expect(screen.getByTestId("settings-kernel-error")).toHaveTextContent(
        'Kernel "v159.0-beta.43" is currently used by 2 running profile(s).'
      );
    });

    // 4. Backups tab: SQLite Online Backups list + Create Backup Now
    fireEvent.click(screen.getByTestId("settings-nav-backups"));
    expect(
      await screen.findByText("manager-20261204-040000.db")
    ).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("settings-backup-now-btn"));
    await waitFor(() => {
      expect(createBackupSpy).toHaveBeenCalledTimes(1);
    });
  });

  it("syncs section navigation with uiStore, clears mirror URL via tri-state null, fetches/downloads/cancels remote kernels, and supports manual path fallback modals for offline .zip & geoip.mmdb", async () => {
    const bootstrap = makeBootstrap({
      settings: {
        language: "en-US",
        theme: "light",
        strict_proxy_mode: false,
        idle_lock_minutes: null,
        kernel_mirror_url: "https://old-mirror.example.com",
        kernel_download_proxy_id: null,
        trash_retention_days: 30,
        geoip_mmdb_rel_path: null,
        browser_window_mode: "quarter_screen",
        browser_window_width: 960,
        browser_window_height: 540,
        remember_window_geometry: true,
      },
    });
    mockDefaultSettingsApis(bootstrap);

    const updateSettingsSpy = vi
      .spyOn(api, "updateSettings")
      .mockResolvedValue({
        ...bootstrap.settings,
        kernel_mirror_url: null,
      });

    const remoteRelease: RemoteKernelRelease = {
      tag_name: "v160.0-beta.1",
      version: "v160.0-beta.1",
      firefox_major: 160,
      prerelease: true,
      published_at: "2026-12-03T00:00:00Z",
      asset_name: "camoufox-160.0-beta.1-lin.x86_64.zip",
      download_url: "https://example.invalid/camoufox-160.zip",
      size_bytes: 130_000_000,
      sha256: "99887766554433221100",
      interface_version: 2,
      manifest: null,
    };

    const fetchRemoteSpy = vi
      .spyOn(api, "fetchRemoteKernels")
      .mockResolvedValue([remoteRelease]);
    const downloadSpy = vi
      .spyOn(api, "downloadKernel")
      .mockResolvedValue({
        ...SAMPLE_KERNELS[0],
        version: "v160.0-beta.1",
        firefox_major: 160,
      });
    const cancelSpy = vi
      .spyOn(api, "cancelKernelDownload")
      .mockResolvedValue(true);
    vi.spyOn(platform, "pickOpenFile").mockResolvedValue(null);
    const importOfflineSpy = vi
      .spyOn(api, "importOfflineKernel")
      .mockResolvedValue(SAMPLE_KERNELS[1]);
    const importGeoipSpy = vi
      .spyOn(api, "importGeoipMmdb")
      .mockResolvedValue({
        available: true,
        rel_path: "geoip/geoip.mmdb",
        file_size_bytes: 32 * 1024 * 1024,
        database_type: "GeoLite2-City",
        build_epoch: 1_764_500_000,
        ip_version: 6,
      });

    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    // Section nav sync
    fireEvent.click(screen.getByTestId("settings-nav-kernels"));
    expect(useUiStore.getState().activeSettingsSection).toBe("kernels");
    expect(screen.getByTestId("settings-section-kernels")).toHaveAttribute(
      "data-active",
      "true"
    );

    // Clear existing mirror URL -> sends explicit null ONLY for cleared field
    const advToggle = screen.getByTestId("settings-kernel-advanced-toggle");
    expect(advToggle).toHaveTextContent("Mirror");
    fireEvent.click(advToggle);
    const mirrorInput = screen.getByTestId("settings-kernel-mirror-input");
    fireEvent.change(mirrorInput, { target: { value: "" } });
    fireEvent.click(screen.getByTestId("settings-save-kernel-config"));
    await waitFor(() => {
      expect(updateSettingsSpy).toHaveBeenCalledWith({
        kernel_mirror_url: null,
      });
    });

    // Fetch & download remote kernel release
    fireEvent.click(screen.getByTestId("settings-fetch-releases"));
    const downloadBtn = await screen.findByTestId(
      "kernel-download-v160.0-beta.1"
    );
    expect(fetchRemoteSpy).toHaveBeenCalledWith(null, null);
    fireEvent.click(downloadBtn);
    await waitFor(() => {
      expect(downloadSpy).toHaveBeenCalledWith("v160.0-beta.1", null, null);
    });

    // Live download progress strip + cancel button
    useUiStore.getState().setKernelDownload({
      version: "v160.0-beta.1",
      phase: "verifying",
      downloaded_bytes: 130_000_000,
      total_bytes: 130_000_000,
      speed_bps: 0,
      error: null,
    });
    expect(
      await screen.findByTestId("settings-kernel-download-progress")
    ).toHaveTextContent("Verifying SHA-256");
    fireEvent.click(screen.getByTestId("settings-cancel-kernel-download"));
    await waitFor(() => {
      expect(cancelSpy).toHaveBeenCalledWith("v160.0-beta.1");
    });

    // Offline .zip manual path fallback modal
    fireEvent.click(screen.getByTestId("settings-import-offline-kernel"));
    const zipDialog = await screen.findByRole("dialog");
    fireEvent.change(
      within(zipDialog).getByPlaceholderText("/path/to/camoucat.zip"),
      { target: { value: "/data/camoufox-158.zip" } }
    );
    fireEvent.click(
      within(zipDialog).getByRole("button", { name: "Import Local .zip" })
    );
    await waitFor(() => {
      expect(importOfflineSpy).toHaveBeenCalledWith(
        "/data/camoufox-158.zip",
        null
      );
    });

    // GeoIP .mmdb manual path fallback modal (under Network tab)
    fireEvent.click(screen.getByTestId("settings-nav-network"));
    fireEvent.click(screen.getByTestId("settings-import-geoip"));
    const mmdbDialog = await screen.findByRole("dialog");
    fireEvent.change(
      within(mmdbDialog).getByPlaceholderText("/path/to/GeoLite2-City.mmdb"),
      { target: { value: "/data/GeoLite2-City.mmdb" } }
    );
    fireEvent.click(
      within(mmdbDialog).getByRole("button", { name: "Import geoip.mmdb" })
    );
    await waitFor(() => {
      expect(importGeoipSpy).toHaveBeenCalledWith("/data/GeoLite2-City.mmdb");
    });
  });

  it("supports Change Master Password, Disable Master Password, and Idle Auto-Lock in master_password mode", async () => {
    const masterBootstrap = makeBootstrap({
      vault_status: {
        mode: "master_password",
        unlocked: true,
        key_storage: "master_password",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      },
      settings: {
        language: "en-US",
        theme: "light",
        strict_proxy_mode: false,
        idle_lock_minutes: 15,
        kernel_mirror_url: null,
        kernel_download_proxy_id: null,
        trash_retention_days: 30,
        geoip_mmdb_rel_path: null,
        browser_window_mode: "quarter_screen",
        browser_window_width: 960,
        browser_window_height: 540,
        remember_window_geometry: true,
      },
    });
    mockDefaultSettingsApis(masterBootstrap);

    const changeSpy = vi
      .spyOn(api, "changeMasterPassword")
      .mockResolvedValue(masterBootstrap.vault_status);
    const disableSpy = vi
      .spyOn(api, "disableMasterPassword")
      .mockResolvedValue({
        mode: "seamless",
        unlocked: true,
        key_storage: "os_keyring",
        portable_unprotected: false,
        idle_lock_minutes: 15,
      });
    const idleSpy = vi
      .spyOn(api, "setIdleLockMinutes")
      .mockResolvedValue({
        ...masterBootstrap.vault_status,
        idle_lock_minutes: 30,
      });

    renderWithProviders(<SettingsView bootstrap={masterBootstrap} />);
    fireEvent.click(screen.getByTestId("settings-nav-vault"));

    // Portable banner must NOT appear when portable_unprotected is false
    expect(
      screen.queryByTestId("portable-unprotected-banner")
    ).not.toBeInTheDocument();

    // Change Master Password
    fireEvent.click(screen.getByTestId("vault-change-master-btn"));
    const changeForm = screen.getByTestId("vault-change-form");
    fireEvent.change(
      within(changeForm).getByLabelText("Current Master Password"),
      { target: { value: "OldPass#2026" } }
    );
    fireEvent.change(within(changeForm).getByLabelText("New Master Password"), {
      target: { value: "NewPass#2026" },
    });
    fireEvent.change(
      within(changeForm).getByLabelText("Confirm New Password"),
      { target: { value: "NewPass#2026" } }
    );
    fireEvent.submit(changeForm);
    await waitFor(() => {
      expect(changeSpy).toHaveBeenCalledWith("OldPass#2026", "NewPass#2026");
    });

    // Idle Auto-Lock change (15 -> 30 min)
    const idleTrigger = screen.getByTestId("settings-idle-lock-select");
    fireEvent.keyDown(idleTrigger, { key: "ArrowDown" });
    const opt30 = await screen.findByRole("option", { name: "30 min" });
    fireEvent.click(opt30);
    await waitFor(() => {
      expect(idleSpy).toHaveBeenCalledWith(30);
    });

    // Disable Master Password
    fireEvent.click(screen.getByTestId("vault-disable-master-btn"));
    const disableForm = screen.getByTestId("vault-disable-form");
    fireEvent.change(
      within(disableForm).getByLabelText("Current Master Password"),
      { target: { value: "NewPass#2026" } }
    );
    fireEvent.submit(disableForm);
    await waitFor(() => {
      expect(disableSpy).toHaveBeenCalledWith("NewPass#2026");
    });
  });

  it("keeps switches independent during queued saves and rolls back only the failed choice", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    let stored = bootstrap.settings;
    vi.mocked(api.getSettings).mockImplementation(async () => ({ ...stored }));
    let finishFirst!: () => void;
    const firstSave = new Promise<void>((resolve) => { finishFirst = resolve; });
    const update = vi.spyOn(api, "updateSettings")
      .mockImplementationOnce(async () => {
        await firstSave;
        stored = { ...stored, firefox_disable_extension_auto_updates: true };
        return { ...stored };
      })
      .mockRejectedValueOnce(new Error("Could not save window preference"));

    renderWithProviders(<SettingsView bootstrap={bootstrap} />);
    const remember = screen.getByTestId("settings-window-remember-switch");
    const updates = screen.getByTestId("settings-firefox-ext-auto-updates-switch");
    fireEvent.click(updates);
    await waitFor(() => expect(updates).toHaveAttribute("aria-busy", "true"));
    expect(updates).toBeChecked();
    expect(remember).toBeEnabled();
    expect(remember).toBeChecked();
    expect(remember).toHaveAttribute("aria-busy", "false");

    fireEvent.click(remember);
    await waitFor(() => expect(remember).not.toBeChecked());
    expect(update).toHaveBeenCalledTimes(1);
    expect(updates).toBeChecked();
    finishFirst();
    await waitFor(() => expect(remember).toHaveAttribute("aria-busy", "false"));
    expect(update).toHaveBeenNthCalledWith(2, { remember_window_geometry: false });
    expect(remember).toBeChecked();
    expect(updates).toBeChecked();
    expect(updates).toHaveAttribute("aria-busy", "false");
  });

  it("switches curated offline theme presets and resets back to default monochrome", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    const updateSpy = vi
      .spyOn(api, "updateSettings")
      .mockImplementation(async (patch) => ({
        ...bootstrap.settings,
        theme: patch.theme ?? bootstrap.settings.theme,
      }));

    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    expect(screen.getByTestId("settings-preset-switcher")).toBeInTheDocument();
    expect(screen.queryByTestId("settings-preset-reset")).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("settings-preset-tokyo-night"));
    await waitFor(() => {
      expect(document.documentElement.dataset.themePreset).toBe("tokyo-night");
      expect(document.documentElement.dataset.theme).toBe("dark");
    });
    expect(updateSpy).toHaveBeenCalledWith({ theme: "dark" });

    const resetBtn = await screen.findByTestId("settings-preset-reset");
    fireEvent.click(resetBtn);
    await waitFor(() => {
      expect(document.documentElement.dataset.themePreset).toBe("default");
    });
  });

  it("configures default browser window size modes, validates custom dimensions after interaction with synced ARIA state, toggles remember-geometry, and localizes in zh-CN", async () => {
    const bootstrap = makeBootstrap();
    let currentSettings: AppSettings = { ...bootstrap.settings };
    vi.spyOn(api, "getSettings").mockImplementation(async () => ({
      ...currentSettings,
    }));
    vi.spyOn(api, "getVaultStatus").mockResolvedValue(bootstrap.vault_status);
    vi.spyOn(api, "getGeoipStatus").mockResolvedValue(bootstrap.geoip_status);
    vi.spyOn(api, "listInstalledKernels").mockResolvedValue(SAMPLE_KERNELS);
    vi.spyOn(api, "listProxies").mockResolvedValue([]);
    vi.spyOn(api, "listDbBackups").mockResolvedValue(SAMPLE_BACKUPS);

    const updateSpy = vi
      .spyOn(api, "updateSettings")
      .mockImplementation(async (patch) => {
        currentSettings = {
          ...currentSettings,
          ...(patch.language ? { language: patch.language } : {}),
          ...(patch.theme ? { theme: patch.theme } : {}),
          ...(patch.browser_window_mode
            ? { browser_window_mode: patch.browser_window_mode }
            : {}),
          ...(typeof patch.browser_window_width === "number"
            ? { browser_window_width: patch.browser_window_width }
            : {}),
          ...(typeof patch.browser_window_height === "number"
            ? { browser_window_height: patch.browser_window_height }
            : {}),
          ...(typeof patch.remember_window_geometry === "boolean"
            ? { remember_window_geometry: patch.remember_window_geometry }
            : {}),
        };
        return { ...currentSettings };
      });

    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    // Default state: Quarter Screen active, Remember switch ON, custom form hidden
    const quarterCard = screen.getByTestId("settings-window-mode-quarter_screen");
    const presetCard = screen.getByTestId("settings-window-mode-hardware_preset");
    const customCard = screen.getByTestId("settings-window-mode-custom");
    expect(quarterCard).toHaveAttribute("aria-checked", "true");
    expect(presetCard).toHaveAttribute("aria-checked", "false");
    expect(customCard).toHaveAttribute("aria-checked", "false");
    expect(
      screen.queryByTestId("settings-window-custom-form")
    ).not.toBeInTheDocument();

    const rememberSwitch = screen.getByTestId("settings-window-remember-switch");
    expect(rememberSwitch).toHaveAttribute("aria-checked", "true");

    // Keyboard roving arrow navigation from quarter_screen -> hardware_preset
    quarterCard.focus();
    fireEvent.keyDown(quarterCard, { key: "ArrowRight" });
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        browser_window_mode: "hardware_preset",
      });
    });
    expect(presetCard).toHaveAttribute("aria-checked", "true");

    // Switch to Custom mode -> persists mode & reveals accessible inputs starting at aria-invalid="false"
    fireEvent.click(customCard);
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        browser_window_mode: "custom",
      });
    });

    const widthInput = screen.getByTestId("settings-window-width-input");
    const heightInput = screen.getByTestId("settings-window-height-input");
    expect(widthInput).toHaveAttribute("aria-invalid", "false");
    expect(heightInput).toHaveAttribute("aria-invalid", "false");
    expect(
      screen.queryByTestId("settings-window-width-error")
    ).not.toBeInTheDocument();

    // Changing to invalid value BEFORE blur/submit must not show premature error
    updateSpy.mockClear();
    fireEvent.change(widthInput, { target: { value: "200" } });
    expect(widthInput).toHaveAttribute("aria-invalid", "false");
    expect(
      screen.queryByTestId("settings-window-width-error")
    ).not.toBeInTheDocument();

    // Submitting invalid form reveals error, syncs aria-invalid="true" & aria-describedby, focuses first invalid input, blocks IPC
    fireEvent.change(heightInput, { target: { value: "9999" } });
    fireEvent.click(screen.getByTestId("settings-window-custom-save"));
    const widthErr = screen.getByTestId("settings-window-width-error");
    const heightErr = screen.getByTestId("settings-window-height-error");
    expect(widthInput).toHaveAttribute("aria-invalid", "true");
    expect(heightInput).toHaveAttribute("aria-invalid", "true");
    expect(widthInput.getAttribute("aria-describedby")).toContain(widthErr.id);
    expect(heightInput.getAttribute("aria-describedby")).toContain(heightErr.id);
    expect(document.activeElement).toBe(widthInput);
    expect(updateSpy).not.toHaveBeenCalled();

    // Non-integer values (e.g. "960.5") are also rejected
    fireEvent.change(widthInput, { target: { value: "960.5" } });
    expect(widthInput).toHaveAttribute("aria-invalid", "true");

    // Fixing both inputs clears errors immediately & submits exact integer patch
    fireEvent.change(widthInput, { target: { value: "1280" } });
    fireEvent.change(heightInput, { target: { value: "720" } });
    expect(widthInput).toHaveAttribute("aria-invalid", "false");
    expect(heightInput).toHaveAttribute("aria-invalid", "false");
    expect(
      screen.queryByTestId("settings-window-width-error")
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("settings-window-custom-save"));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        browser_window_mode: "custom",
        browser_window_width: 1280,
        browser_window_height: 720,
      });
    });

    // Toggle Remember last window size & position OFF
    fireEvent.click(rememberSwitch);
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        remember_window_geometry: false,
      });
    });
    expect(rememberSwitch).toHaveAttribute("aria-checked", "false");

    // Verify zh-CN localization & Chinese search keyword discovery
    fireEvent.click(screen.getByTestId("settings-language-option-zh-CN"));
    await waitFor(() => {
      expect(screen.getByText("默认浏览器窗口大小")).toBeInTheDocument();
      expect(screen.getByText("1/4 屏")).toBeInTheDocument();
      expect(screen.getByText("硬件预设")).toBeInTheDocument();
      expect(screen.getByText("自定义宽高")).toBeInTheDocument();
      expect(
        screen.getByText("记住每个配置的窗口位置和大小")
      ).toBeInTheDocument();
    });

    const searchInput = screen.getByTestId("settings-search-input");
    fireEvent.change(searchInput, { target: { value: "窗口" } });
    expect(screen.getByTestId("settings-section-general")).toBeInTheDocument();
  });
});

function makeProfileItem(
  overrides: Partial<ProfileListItem> = {}
): ProfileListItem {
  return {
    id: "prof-1",
    name: "Alpha Account",
    group_id: null,
    proxy_id: null,
    kernel_version: null,
    startup_urls: [],
    notes: "",
    status_badge: null,
    color: null,
    avatar_icon: null,
    ubo_enabled: true,
    launch_count: 0,
    last_used_at: null,
    revision: 1,
    created_at: 1_764_000_000,
    updated_at: 1_764_000_000,
    deleted_at: null,
    runtime_status: "idle",
    preset_id: "win11-desktop",
    target_os: "windows",
    device_label: "Windows 11",
    gpu_summary: "ANGLE",
    primary_email: "alpha@example.com",
    has_totp: false,
    tag_ids: [],
    ...overrides,
  };
}

describe("Chrome, Avatar & CommandPalette accessibility hardening", () => {
  it("uses text-text-inverse on danger Button and ascending explicit px sizes on ProfileAvatar", () => {
    const { container } = render(
      <div>
        <Button variant="danger">Delete</Button>
        <ProfileAvatar name="A" status="idle" size="sm" />
        <ProfileAvatar name="B" status="idle" size="md" />
        <ProfileAvatar name="C" status="idle" size="lg" />
        <ProfileAvatar name="D" status="idle" size="xl" />
        <ProfileAvatar name="Steam" avatarIcon="platform:steam" status="idle" size="md" />
        <ProfileAvatar name="PayPal" avatarIcon="platform:paypal" status="idle" size="md" />
      </div>
    );

    const dangerBtn = screen.getByRole("button", { name: "Delete" });
    expect(dangerBtn.className).toContain("text-text-inverse");
    expect(dangerBtn.className).not.toContain("text-white");

    const avatars = Array.from(container.querySelectorAll<HTMLElement>("[data-avatar-kind]"));
    expect(avatars[0].className).toContain("h-[24px]");
    expect(avatars[1].className).toContain("h-[30px]");
    expect(avatars[2].className).toContain("h-[34px]");
    expect(avatars[3].className).toContain("h-[44px]");

    // Steam uses adaptive monochrome text color; colored icons use CSS-var oklab mix.
    expect(avatars[4].style.color).toBe("var(--text-primary)");
    expect(avatars[5].style.color).toContain("--avatar-platform-mix");
    expect(avatars[5].style.color).toContain("in oklab");
  });

  it("opens AvatarPickerPopover directly on active token tab, keeps tab on Reset, dims color strip on platform:*, and matches circle trigger radius", async () => {
    function ControlledPicker({ initialIcon }: { initialIcon: string | null }) {
      const [icon, setIcon] = React.useState<string | null>(initialIcon);
      const [color, setColor] = React.useState<string | null>("#3F8E7B");
      return (
        <AvatarPickerPopover
          name="Shop"
          color={color}
          avatarIcon={icon}
          onChangeAvatarIcon={setIcon}
          onChangeColor={setColor}
        />
      );
    }

    useUiStore.getState().setProfileAvatarShape("circle");
    const { unmount } = renderWithProviders(
      <ControlledPicker initialIcon="icon:store" />
    );

    const trigger = screen.getByTestId("avatar-picker-trigger");
    expect(trigger.className).toContain("rounded-full");

    fireEvent.click(trigger);
    expect(await screen.findByTestId("avatar-picker-popover")).toBeInTheDocument();
    expect(screen.getByTestId("avatar-tab-icon")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByTestId("avatar-color-strip")).not.toHaveAttribute("data-color-dimmed");
    expect(document.activeElement).not.toBe(document.body);

    // Resetting while on Icon tab must not yank the user back to Platforms tab.
    fireEvent.click(screen.getByTestId("avatar-picker-reset"));
    expect(screen.getByTestId("avatar-tab-icon")).toHaveAttribute("aria-selected", "true");
    unmount();

    useUiStore.getState().setProfileAvatarShape("squircle");
    renderWithProviders(<ControlledPicker initialIcon="platform:google" />);
    const platformTrigger = screen.getByTestId("avatar-picker-trigger");
    expect(platformTrigger.className).toContain("rounded-[10px]");

    fireEvent.click(platformTrigger);
    expect(await screen.findByTestId("avatar-platform-search")).toBeInTheDocument();
    expect(screen.getByTestId("avatar-color-strip")).toHaveAttribute(
      "data-color-dimmed",
      "true"
    );
  });

  it("guards CommandPalette IME composition, uses topAnchored flex layout, recovers failed stopProfile, and routes launch preflight errors", async () => {
    const runningItem = makeProfileItem({
      id: "prof-run",
      name: "Running Profile",
      runtime_status: "running",
    });
    const idleItem = makeProfileItem({
      id: "prof-idle",
      name: "Idle Profile",
      runtime_status: "idle",
    });
    vi.spyOn(api, "listProfiles").mockResolvedValue([runningItem, idleItem]);
    const stopSpy = vi
      .spyOn(api, "stopProfile")
      .mockRejectedValueOnce(new CfmAppError("INTERNAL_ERROR", { detail: "kill failed" }));
    const launchSpy = vi
      .spyOn(api, "launchProfile")
      .mockRejectedValueOnce(new CfmAppError("PROXY_UNREACHABLE"));

    useUiStore.setState({
      activeNav: "proxies",
      commandPaletteOpen: true,
      liveStatuses: { "prof-run": "running" },
      launchPreflight: null,
    });

    const { queryClient } = renderWithProviders(<CommandPalette />);
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries");

    const dialog = await screen.findByTestId("command-palette");
    expect(dialog.className).toContain("top-[max(1.5rem,10vh)]");
    expect(screen.getByRole("listbox").className).toContain("min-h-0 flex-1");

    await screen.findByRole("option", { name: /Running Profile/i });
    const input = screen.getByTestId("command-palette-input");

    // IME composition Enter & keyCode 229 must not trigger stop/launch.
    fireEvent.keyDown(input, { key: "Enter", isComposing: true });
    fireEvent.keyDown(input, { key: "Enter", keyCode: 229 });
    expect(stopSpy).not.toHaveBeenCalled();

    // Real Enter stops the selected running profile; failure resets status to "running" and invalidates runningProfileIds.
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() => {
      expect(stopSpy).toHaveBeenCalledWith("prof-run");
      expect(useUiStore.getState().liveStatuses["prof-run"]).toBe("running");
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: queryKeys.runningProfileIds,
      });
    });

    // Reopen palette and launch idle profile that fails with a preflight error.
    useUiStore.getState().setCommandPaletteOpen(true);
    const idleOpt = await screen.findByRole("option", { name: /Idle Profile/i });
    fireEvent.click(idleOpt);

    await waitFor(() => {
      expect(launchSpy).toHaveBeenCalledWith("prof-idle");
      expect(useUiStore.getState().activeNav).toBe("profiles");
      expect(useUiStore.getState().liveStatuses["prof-idle"]).toBe("idle");
      expect(useUiStore.getState().launchPreflight).toMatchObject({
        profileId: "prof-idle",
        profileName: "Idle Profile",
        canForceIgnore: true,
      });
    });
  });

  it("keeps WindowTitleBar compact controls unclipped and lifts ToastViewport above floating download pill or bottom dock", () => {
    useUiStore.setState({
      activeNav: "profiles",
      bottomDockVisible: false,
      kernelDownload: {
        version: "v159.0-beta.43",
        phase: "downloading",
        downloaded_bytes: 1024,
        total_bytes: 2048,
        speed_bps: 512,
        error: null,
      },
    });
    useUiStore.getState().pushToast({ message: "Saved cleanly", tone: "success" });

    renderWithProviders(
      <AppShell
        brand={DEFAULT_BRAND}
        runningCount={0}
        onLockVault={() => {}}
        vaultStatus={{
          mode: "master_password",
          unlocked: true,
          key_storage: "master_password",
          portable_unprotected: false,
          idle_lock_minutes: 15,
        }}
      >
        <div>Body</div>
      </AppShell>
    );

    const titlebar = screen.getByTestId("window-titlebar");
    const brandBtn = screen.getByTestId("brand-home-btn");
    expect(brandBtn).toHaveAttribute("aria-label", DEFAULT_BRAND.app_name);
    expect(brandBtn.parentElement?.className).toContain("@container");
    expect(brandBtn.parentElement?.className).toContain("min-w-[36px]");

    const appName = within(titlebar).getByText(DEFAULT_BRAND.app_name);
    expect(appName.className).toContain("@[92px]:inline");
    expect(appName.className).not.toContain("lg:inline");
    expect(appName.className).not.toContain("md:inline");

    const cmdBtn = screen.getByTestId("titlebar-command-trigger");
    const kbd = cmdBtn.querySelector("kbd");
    expect(kbd?.className).toContain("lg:inline");
    expect(kbd?.className).not.toContain("sm:inline");

    const closeBtn = screen.getByTestId("window-close-btn");
    expect(closeBtn.parentElement?.parentElement?.className).toContain("min-w-max");
    expect(closeBtn.parentElement?.parentElement?.className).not.toContain("min-w-0");

    const downloadPill = screen.getByTestId("floating-kernel-download");
    expect(downloadPill.className).toContain("bottom-[44px]");

    // While the bottom-right download pill is visible, ToastViewport lifts to bottom-[96px] to avoid overlap.
    const toastRegion = screen.getByRole("status").parentElement;
    expect(toastRegion?.className).toContain("bottom-[96px]");

    // Clearing the download pill drops ToastViewport back to bottom-[44px]; showing bottomDock lifts it again.
    act(() => {
      useUiStore.setState({ kernelDownload: null, bottomDockVisible: false });
    });
    expect(screen.getByRole("status").parentElement?.className).toContain("bottom-[44px]");

    act(() => {
      useUiStore.setState({ bottomDockVisible: true });
    });
    expect(screen.getByRole("status").parentElement?.className).toContain("bottom-[96px]");

    // Standalone sanity check on exported components
    const { unmount } = renderWithProviders(
      <>
        <WindowTitleBar brand={DEFAULT_BRAND} showNavigation={false} />
        <ToastViewport />
      </>
    );
    unmount();
  });

  it("hides floating download pill on settings/kernels and deep-links from profiles", () => {
    useUiStore.setState({
      activeNav: "settings",
      activeSettingsSection: "kernels",
      activeKernelEngineTab: "camoufox",
    });
    useUiStore.getState().setKernelDownload(
      {
        version: "apostate-155.0.8059.31-v0.5.1",
        phase: "downloading",
        downloaded_bytes: 512,
        total_bytes: 2048,
        speed_bps: 256,
        error: null,
      },
      "chromium"
    );

    const { rerender } = renderWithProviders(
      <AppShell brand={DEFAULT_BRAND} runningCount={0}>
        <div>Body</div>
      </AppShell>
    );
    expect(
      screen.queryByTestId("floating-kernel-download")
    ).not.toBeInTheDocument();

    useUiStore.setState({ activeNav: "profiles" });
    rerender(
      <QueryClientProvider client={createTestQueryClient()}>
        <TooltipProvider delayDuration={0}>
          <AppShell brand={DEFAULT_BRAND} runningCount={0}>
            <div>Body</div>
          </AppShell>
        </TooltipProvider>
      </QueryClientProvider>
    );

    const pill = screen.getByTestId("floating-kernel-download");
    fireEvent.click(pill);
    expect(useUiStore.getState().activeNav).toBe("settings");
    expect(useUiStore.getState().activeSettingsSection).toBe("kernels");
    expect(useUiStore.getState().activeKernelEngineTab).toBe("chromium");
  });

  it("hides KernelOnboardingBanner when activeChromiumKernel is ready and supports Chromium Kernels tab, AliasMode disclosure, and BYO registration", async () => {
    const chromiumKernel: KernelRecord = {
      version: "apostate-v0.5.1",
      firefox_major: 136,
      engine_kind: "chromium",
      dialect: "apostate",
      source_repo: "heretic-tech/apostate",
      binary_path_override: null,
      dir_rel_path: "kernels/chromium-apostate-v0.5.1",
      sha256: "deadbeef12345678",
      source: "github",
      ubo_rel_path: null,
      is_active: true,
      installed_at: 1_764_500_000,
    };
    const byoKernel: KernelRecord = {
      ...chromiumKernel,
      version: "byo-custom-ovo",
      dialect: "ovobrowser",
      binary_path_override: "/opt/ovo/chrome",
      source: "byo",
      is_active: false,
    };

    // KernelOnboardingBanner stays hidden when activeChromiumKernel is present even if Camoucat is null
    const bootstrap = makeBootstrap({
      active_kernel: null,
      active_chromium_kernel: chromiumKernel,
    });
    const { container, unmount: unmountBanner } = renderWithProviders(
      <KernelOnboardingBanner
        activeKernel={null}
        activeChromiumKernel={chromiumKernel}
        settings={bootstrap.settings}
      />
    );
    expect(container.firstChild).toBeNull();
    unmountBanner();

    mockDefaultSettingsApis(bootstrap);
    vi.spyOn(api, "listInstalledKernels")
      .mockResolvedValueOnce([...SAMPLE_KERNELS, chromiumKernel])
      .mockResolvedValue([...SAMPLE_KERNELS, chromiumKernel, byoKernel]);
    const fetchSpy = vi
      .spyOn(api, "fetchRemoteKernels")
      .mockResolvedValue([
        {
          tag_name: "v136.0-aliasmode-pre",
          version: "v136.0-aliasmode-pre",
          firefox_major: 136,
          engine_kind: "chromium",
          dialect: "apostate",
          source_repo: "aliasmode/aliasmode-chromium",
          archive_format: "tar_zst",
          asset_name: "aliasmode-linux-x64.tar.zst",
          download_url: "https://example.invalid/aliasmode.tar.zst",
          size_bytes: 120_000_000,
          sha256: null,
          interface_version: 1,
          manifest: null,
          published_at: "2026-12-01T00:00:00Z",
          prerelease: true,
        },
      ]);
    const registerSpy = vi
      .spyOn(api, "registerCustomKernel")
      .mockResolvedValue(byoKernel);

    useUiStore.setState({ activeSettingsSection: "kernels" });
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    // Switch to Chromium tab (Radix Tabs responds on mouseDown)
    const crTab = await screen.findByTestId("kernels-tab-chromium");
    fireEvent.mouseDown(crTab, { button: 0 });
    fireEvent.click(crTab);

    // Collapsed summary bar retains active upstream repo + GPL-3.0 badge
    const advToggle = await screen.findByTestId(
      "settings-kernel-advanced-toggle"
    );
    expect(advToggle).toHaveAttribute("aria-expanded", "false");
    expect(advToggle).toHaveTextContent("heretic-tech/apostate");
    expect(advToggle).toHaveTextContent("GPL-3.0");
    expect(
      screen.queryByTestId("kernels-chromium-upstream-panel")
    ).not.toBeInTheDocument();
    expect(screen.getAllByText(/GPL-3\.0/i).length).toBeGreaterThanOrEqual(2);

    // Expand advanced options, switch upstream repo to AliasMode Chromium
    fireEvent.click(advToggle);
    expect(
      await screen.findByTestId("kernels-chromium-upstream-panel")
    ).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("chromium-source-aliasmode"));
    expect(screen.getByText(/AliasMode Chromium/i)).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("settings-fetch-releases"));
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        null,
        null,
        "chromium",
        "aliasmode/aliasmode-chromium"
      );
    });

    // Register BYO custom local binary
    fireEvent.click(screen.getByTestId("settings-register-byo-kernel"));
    const byoDialog = await screen.findByTestId("byo-kernel-dialog");
    fireEvent.change(within(byoDialog).getByTestId("byo-binary-path-input"), {
      target: { value: "/opt/ovo/chrome" },
    });
    fireEvent.change(within(byoDialog).getByTestId("byo-label-input"), {
      target: { value: "byo-custom-ovo" },
    });
    fireEvent.click(within(byoDialog).getByTestId("byo-submit-btn"));

    await waitFor(() => {
      expect(registerSpy).toHaveBeenCalledWith(
        "/opt/ovo/chrome",
        "apostate",
        "byo-custom-ovo"
      );
    });
    expect(
      await screen.findByTestId("kernel-byo-badge-byo-custom-ovo")
    ).toBeInTheDocument();
  });

  it("distinguishes Chromium patch releases sharing a Chromium version, shows release dates, and isolates download state", async () => {
    const sha051 = "8e55e44fb7f5".padEnd(64, "a");
    const sha050 = "4e13ab9be567".padEnd(64, "b");
    const legacyInstalled: KernelRecord = {
      version: "apostate-155.0.8059.31",
      firefox_major: 155,
      engine_kind: "chromium",
      dialect: "apostate",
      source_repo: "heretic-tech/apostate",
      binary_path_override: null,
      dir_rel_path: "kernels/apostate-155.0.8059.31",
      sha256: sha051,
      source: "github",
      ubo_rel_path: null,
      is_active: true,
      installed_at: 1730000000,
    };
    const bootstrap = makeBootstrap({
      active_chromium_kernel: legacyInstalled,
    });
    mockDefaultSettingsApis(bootstrap);
    vi.spyOn(api, "listInstalledKernels").mockResolvedValue([legacyInstalled]);
    vi.spyOn(api, "fetchRemoteKernels").mockResolvedValue([
      {
        tag_name: "v0.5.1",
        version: "apostate-155.0.8059.31-v0.5.1",
        firefox_major: 155,
        chromium_version: "155.0.8059.31",
        engine_kind: "chromium",
        dialect: "apostate",
        source_repo: "heretic-tech/apostate",
        archive_format: "zip",
        asset_name: "apostate-155.0.8059.31-windows-x64.zip",
        download_url: "https://example.invalid/v0.5.1.zip",
        size_bytes: 190_000_000,
        sha256: sha051,
        interface_version: 1,
        manifest: null,
        published_at: "2026-10-05T10:00:00Z",
        prerelease: false,
      },
      {
        tag_name: "v0.5.0",
        version: "apostate-155.0.8059.31-v0.5.0",
        firefox_major: 155,
        chromium_version: "155.0.8059.31",
        engine_kind: "chromium",
        dialect: "apostate",
        source_repo: "heretic-tech/apostate",
        archive_format: "zip",
        asset_name: "apostate-155.0.8059.31-windows-x64.zip",
        download_url: "https://example.invalid/v0.5.0.zip",
        size_bytes: 189_000_000,
        sha256: sha050,
        interface_version: 1,
        manifest: null,
        published_at: "2026-09-28T10:00:00Z",
        prerelease: false,
      },
    ]);
    let resolveDownload!: (rec: KernelRecord) => void;
    const downloadSpy = vi.spyOn(api, "downloadKernel").mockImplementation(
      () =>
        new Promise<KernelRecord>((resolve) => {
          resolveDownload = resolve;
        })
    );

    useUiStore.setState({ activeSettingsSection: "kernels" });
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    const crTab = await screen.findByTestId("kernels-tab-chromium");
    fireEvent.mouseDown(crTab, { button: 0 });
    fireEvent.click(crTab);
    fireEvent.click(await screen.findByTestId("settings-fetch-releases"));

    const btn051 = await screen.findByTestId(
      "kernel-download-apostate-155.0.8059.31-v0.5.1"
    );
    expect(screen.getByTestId("kernel-latest-badge")).toHaveTextContent(
      "Latest"
    );
    expect(screen.getByText("v0.5.1")).toBeInTheDocument();
    expect(screen.getAllByText("2026-10-05").length).toBeGreaterThanOrEqual(1);

    // Older same-chromium_version patch starts collapsed behind group toggle
    expect(
      screen.queryByTestId("kernel-download-apostate-155.0.8059.31-v0.5.0")
    ).not.toBeInTheDocument();

    // SHA-256 copy button checks writeClipboardText boolean return
    const copyShaSpy = vi
      .spyOn(platform, "writeClipboardText")
      .mockResolvedValueOnce(true)
      .mockResolvedValueOnce(false);
    const copyShaBtn = screen.getByTestId(
      "kernel-copy-sha-apostate-155.0.8059.31-v0.5.1"
    );
    fireEvent.click(copyShaBtn);
    await waitFor(() => {
      expect(copyShaSpy).toHaveBeenCalledWith(sha051);
      expect(
        useUiStore.getState().toasts.some((toast) => toast.message === "Copied")
      ).toBe(true);
    });
    useUiStore.getState().clearToasts();
    fireEvent.click(copyShaBtn);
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

    // Expanding the group toggle reveals older patch v0.5.0
    const groupToggle = screen.getByTestId("kernel-group-toggle-155.0.8059.31");
    expect(groupToggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(groupToggle);
    expect(groupToggle).toHaveAttribute("aria-expanded", "true");

    const btn050 = await screen.findByTestId(
      "kernel-download-apostate-155.0.8059.31-v0.5.0"
    );
    expect(screen.getByText("v0.5.0")).toBeInTheDocument();
    expect(screen.getAllByText("2026-09-28").length).toBeGreaterThanOrEqual(1);

    // Legacy `apostate-155.0.8059.31` matches v0.5.1 by exact SHA-256, NOT v0.5.0.
    expect(btn051.className).toContain("bg-bg-surface");
    expect(btn050.className).toContain("cfm-cta-sculpted");

    // Downloading v0.5.0 must spin ONLY v0.5.0 and pass its unique version key.
    fireEvent.click(btn050);
    await waitFor(() => {
      expect(downloadSpy).toHaveBeenCalledWith(
        "apostate-155.0.8059.31-v0.5.0",
        null,
        null,
        "chromium",
        "heretic-tech/apostate"
      );
    });
    expect(btn050).toHaveTextContent(/Downloading/i);
    expect(btn051).not.toHaveTextContent(/Downloading/i);

    resolveDownload({
      ...legacyInstalled,
      version: "apostate-155.0.8059.31-v0.5.0",
      sha256: sha050,
    });
    await waitFor(() => {
      expect(useUiStore.getState().kernelDownload).toBeNull();
    });
  });

  it.each([
    ["/home/tester/My Data/", "/home/tester/My Data/db/backups/"],
    ["C:\\用户\\本地数据\\", "C:\\用户\\本地数据\\db\\backups\\"],
  ])("opens the backup folder under %s and provides the location if reveal fails", async (data_root, folder) => {
    const bootstrap = { ...makeBootstrap(), data_root };
    mockDefaultSettingsApis(bootstrap);
    const reveal = vi.spyOn(platform, "revealPathInFileManager")
      .mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    const copy = vi.spyOn(platform, "writeClipboardText").mockResolvedValue(true);
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);
    fireEvent.click(screen.getByTestId("settings-nav-backups"));
    const open = await screen.findByRole("button", { name: "Open backup folder" });
    fireEvent.click(open);
    expect(await screen.findByRole("alert")).toHaveTextContent(folder.slice(0, -1));
    expect(reveal).toHaveBeenCalledWith(folder + SAMPLE_BACKUPS[0].file_name);
    expect(copy).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    expect(copy).toHaveBeenCalledWith(folder.slice(0, -1));
    fireEvent.click(open);
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    expect(reveal).toHaveBeenCalledTimes(2);
  });

  it("never reveals a path outside the backup directory", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    vi.mocked(api.listDbBackups).mockResolvedValue([{ ...SAMPLE_BACKUPS[0], rel_path: "../other.db" }]);
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);
    fireEvent.click(screen.getByTestId("settings-nav-backups"));
    await screen.findByText(SAMPLE_BACKUPS[0].file_name);
    expect(screen.queryByRole("button", { name: "Open backup folder" })).toBeNull();
  });

  it("reports failed storage reads and marks cached totals stale independently of the backup list", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    const inspect = vi.mocked(api.inspectStorageUsage).mockRejectedValueOnce(new CfmAppError("IO_ERROR"));
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);
    fireEvent.click(screen.getByTestId("settings-nav-backups"));
    const storage = within(screen.getByTestId("settings-storage-breakdown"));
    expect(await storage.findByRole("alert")).toHaveTextContent("Could not load storage usage.");
    expect(storage.queryByTestId("settings-storage-total")).not.toBeInTheDocument();
    const refresh = storage.getByTestId("settings-storage-refresh-btn");
    fireEvent.click(refresh);
    expect(await storage.findByTestId("settings-storage-total")).toHaveTextContent("327 MB");
    expect(storage.queryByRole("alert")).not.toBeInTheDocument();

    inspect.mockRejectedValueOnce(new CfmAppError("IO_ERROR"));
    fireEvent.click(refresh);
    expect(await storage.findByRole("alert")).toHaveTextContent("Showing the last successful results.");
    expect(storage.getByTestId("settings-storage-total")).toHaveTextContent("327 MB");
    expect(screen.getByText(SAMPLE_BACKUPS[0].file_name)).toBeInTheDocument();
    fireEvent.click(refresh);
    await waitFor(() => expect(storage.queryByRole("alert")).not.toBeInTheDocument());
    expect(inspect).toHaveBeenCalledTimes(4);
  });

  it("shows a failed backup list read instead of an empty list; Retry can confirm a truly empty list", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    const list = vi.mocked(api.listDbBackups)
      .mockRejectedValueOnce(new CfmAppError("IO_ERROR"))
      .mockResolvedValueOnce([]);
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);
    fireEvent.click(screen.getByTestId("settings-nav-backups"));

    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the backup list.");
    expect(screen.queryByText("No database backups created yet.")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("No database backups created yet.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("keeps known backups visible as stale on a failed refresh and clears the warning after retry", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    const list = vi.mocked(api.listDbBackups)
      .mockResolvedValueOnce(SAMPLE_BACKUPS)
      .mockRejectedValueOnce(new CfmAppError("IO_ERROR"))
      .mockResolvedValueOnce([]);
    const { queryClient } = renderWithProviders(<SettingsView bootstrap={bootstrap} />);
    fireEvent.click(screen.getByTestId("settings-nav-backups"));
    expect(await screen.findByText(SAMPLE_BACKUPS[0].file_name)).toBeInTheDocument();
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.backups });
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("Showing the last successful results.");
    expect(screen.getByText(SAMPLE_BACKUPS[0].file_name)).toBeInTheDocument();
    expect(screen.queryByText("No database backups created yet.")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("No database backups created yet.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByText(SAMPLE_BACKUPS[0].file_name)).not.toBeInTheDocument();
    expect(list).toHaveBeenCalledTimes(3);
  });

  it("wires firefox_disable_extension_auto_updates toggle in General and Local Storage Breakdown in Backups", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    const updateSpy = vi
      .spyOn(api, "updateSettings")
      .mockResolvedValue({
        ...bootstrap.settings,
        firefox_disable_extension_auto_updates: true,
      });

    useUiStore.setState({ activeSettingsSection: "general" });
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    const ffToggle = await screen.findByTestId(
      "settings-firefox-ext-auto-updates-switch"
    );
    fireEvent.click(ffToggle);
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        firefox_disable_extension_auto_updates: true,
      });
    });

    // Switch to Backups -> verify Local Storage Breakdown renders inspectStorageUsage report
    fireEvent.click(screen.getByRole("button", { name: /Backups/i }));
    const storageCard = await screen.findByTestId("settings-storage-breakdown");
    expect(
      await within(storageCard).findByText(/327 MB/)
    ).toBeInTheDocument();
    expect(
      within(storageCard).getByTestId("settings-storage-bucket-trash")
    ).toHaveTextContent("11.4 MB");
  });

  it("manages Zero-Trust Loopback Local API, Scoped Agent Keys with 1-click mcp.json, HITL Takeovers, Kill-All, and Security Audit Logs", async () => {
    const bootstrap = makeBootstrap();
    mockDefaultSettingsApis(bootstrap);
    const clipSpy = vi
      .spyOn(platform, "writeClipboardText")
      .mockResolvedValue(true);

    vi.spyOn(api, "getLocalApiStatus").mockResolvedValue({
      enabled: false,
      configured_port: 47321,
      running: false,
      bound_port: null,
      base_url: null,
      active_key_count: 0,
      pending_takeover_count: 1,
      active_agent_profile_count: 1,
    });
    const setConfigSpy = vi
      .spyOn(api, "setLocalApiConfig")
      .mockResolvedValue({
        enabled: true,
        configured_port: 47321,
        running: true,
        bound_port: 47321,
        base_url: "http://127.0.0.1:47321",
        active_key_count: 0,
        pending_takeover_count: 1,
        active_agent_profile_count: 1,
      });
    vi.spyOn(api, "listAgentKeys").mockResolvedValue([]);
    vi.spyOn(api, "listProfiles").mockResolvedValue([]);
    vi.spyOn(api, "listHumanTakeovers").mockResolvedValue([
      {
        id: "tk-1",
        profile_id: "prof-1",
        profile_name: "Shopify Ops",
        agent_key_id: "ak-1",
        agent_name: "Claude Ops",
        reason: "captcha_required",
        note: "Turnstile verification",
        status: "pending",
        created_at: 1_765_000_000_000,
        resolved_at: null,
      },
    ]);
    vi.spyOn(api, "listSecurityAuditLogs").mockResolvedValue([
      {
        id: 1,
        created_at: 1_765_000_001_000,
        actor_type: "agent",
        agent_key_id: "ak-1",
        agent_name: "Claude Ops",
        profile_id: "prof-1",
        action: "egress.blocked",
        decision: "deny",
        target: "evil.example:443",
        reason: "proto=http_connect,reason=domain_not_allowlisted",
      },
    ]);
    const createKeySpy = vi.spyOn(api, "createAgentKey").mockResolvedValue({
      key: {
        id: "ak-new",
        name: "Claude Shopify",
        key_prefix: "oni_ak_00000000",
        scopes: [
          "profiles:read",
          "profiles:launch",
          "autofill:blind",
          "audit:read",
        ],
        allowed_profile_ids: [],
        allowed_domains: ["*.shopify.com", "github.com"],
        rate_limit_rpm: 120,
        expires_at: null,
        revoked_at: null,
        last_used_at: null,
        created_at: 1_765_000_002_000,
        updated_at: 1_765_000_002_000,
      },
      plaintext_token:
        "oni_ak_0000000090abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    });
    const resolveTakeoverSpy = vi
      .spyOn(api, "resolveHumanTakeover")
      .mockResolvedValue({
        id: "tk-1",
        profile_id: "prof-1",
        profile_name: "Shopify Ops",
        agent_key_id: "ak-1",
        agent_name: "Claude Ops",
        reason: "captcha_required",
        note: "Turnstile verification",
        status: "resumed",
        created_at: 1_765_000_000_000,
        resolved_at: 1_765_000_003_000,
      });
    const killAllSpy = vi.spyOn(api, "killAllAgents").mockResolvedValue({
      stopped_profiles: 1,
      rejected_takeovers: 1,
      revoked_keys: 1,
    });

    useUiStore.setState({ activeSettingsSection: "agents" });
    renderWithProviders(<SettingsView bootstrap={bootstrap} />);

    // 1. Toggle Loopback Local API ON
    const apiSwitch = await screen.findByTestId("local-api-enable-switch");
    fireEvent.click(apiSwitch);
    await waitFor(() => {
      expect(setConfigSpy).toHaveBeenCalledWith(true, 47321);
    });

    // 2. Verify pending HITL takeover card & audit log row rendered
    expect(await screen.findByTestId("takeover-card-tk-1")).toBeInTheDocument();
    expect(await screen.findByTestId("audit-row-1")).toHaveTextContent(
      "egress.blocked"
    );
    fireEvent.click(screen.getByTestId("takeover-approve-tk-1"));
    await waitFor(() => {
      expect(resolveTakeoverSpy).toHaveBeenCalledWith("tk-1", true, false);
    });

    // 3. Create Scoped Agent Key with Egress Domain Allowlist & copy 1-click mcp.json
    fireEvent.click(screen.getByTestId("create-agent-key-btn"));
    fireEvent.change(await screen.findByTestId("agent-key-name-input"), {
      target: { value: "Claude Shopify" },
    });
    // High-privilege `cdp:connect` MUST be present and unchecked by default (Audit #1)
    const cdpCheckbox = screen
      .getByText("cdp:connect")
      .closest("label")!
      .querySelector("input[type='checkbox']") as HTMLInputElement;
    expect(cdpCheckbox).not.toBeNull();
    expect(cdpCheckbox.checked).toBe(false);
    fireEvent.change(screen.getByTestId("agent-key-domains-input"), {
      target: { value: "*.shopify.com, github.com" },
    });
    fireEvent.click(screen.getByTestId("agent-key-submit-btn"));
    await waitFor(() => {
      expect(createKeySpy).toHaveBeenCalledWith(
        expect.objectContaining({
          name: "Claude Shopify",
          allowed_domains: ["*.shopify.com", "github.com"],
        })
      );
    });
    expect(
      await screen.findByTestId("created-agent-key-banner")
    ).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("copy-mcp-json-btn"));
    await waitFor(() => {
      expect(clipSpy).toHaveBeenCalledWith(
        expect.stringContaining('"command": "onigiri-mcp"')
      );
    });

    // 4. Trigger Emergency Kill-All Agents with revoke keys checked
    fireEvent.click(screen.getByTestId("kill-all-agents-btn"));
    fireEvent.click(await screen.findByTestId("kill-all-revoke-checkbox"));
    fireEvent.click(screen.getByTestId("kill-all-confirm-btn"));
    await waitFor(() => {
      expect(killAllSpy).toHaveBeenCalledWith(true);
    });
  });
});
