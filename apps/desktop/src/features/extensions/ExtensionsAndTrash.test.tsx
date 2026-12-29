import * as React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nextProvider } from "react-i18next";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import type { ExtensionRecord, Profile, TrashProfileEntry } from "@/lib/api";
import { CfmAppError } from "@/lib/errors";
import { useUiStore } from "@/stores/uiStore";
import { TrashView } from "../trash";
import { ExtensionsView } from "./ExtensionsView";

const mockApi = vi.hoisted(() => ({
  listExtensions: vi.fn(),
  importExtensionXpi: vi.fn(),
  importChromiumExtension: vi.fn(),
  setExtensionDefault: vi.fn(),
  setExtensionStrictIntegrity: vi.fn(),
  trustExtensionHash: vi.fn(),
  verifyExtensionIntegrity: vi.fn(),
  deleteExtension: vi.fn(),
  listTrashProfiles: vi.fn(),
  restoreTrashProfile: vi.fn(),
  purgeTrashProfile: vi.fn(),
  emptyTrash: vi.fn(),
  cleanupExpiredTrash: vi.fn(),
}));

const mockPlatform = vi.hoisted(() => ({
  isTauriInvokeAvailable: vi.fn(() => false),
  pickOpenFile: vi.fn(),
  pickDirectory: vi.fn(),
  writeClipboardText: vi.fn(async () => true),
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      ...mockApi,
    },
  };
});

vi.mock("@/lib/platform", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/platform")>();
  return {
    ...actual,
    ...mockPlatform,
  };
});

function createQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
      },
      mutations: {
        retry: false,
      },
    },
  });
}

function renderWithProviders(ui: React.ReactElement) {
  const queryClient = createQueryClient();
  const result = render(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={queryClient}>{ui}</QueryClientProvider>
    </I18nextProvider>
  );
  return { ...result, queryClient };
}

function makeExtension(
  overrides: Partial<ExtensionRecord> = {}
): ExtensionRecord {
  return {
    id: "ext-1",
    addon_id: "cookie-editor@cgagnier.ca",
    name: "Cookie-Editor",
    version: "1.13.0",
    icon_rel_path: null,
    dir_rel_path: "extensions/ext-1",
    enabled_by_default: false,
    revision: 1,
    created_at: 1733000000,
    updated_at: 1733000000,
    deleted_at: null,
    ...overrides,
  };
}

function makeProfile(overrides: Partial<Profile> = {}): Profile {
  return {
    id: "prof-1",
    name: "Ads Manager #01",
    group_id: null,
    proxy_id: null,
    kernel_version: null,
    startup_urls: [],
    notes: "Legacy Google Ads account",
    status_badge: null,
    color: "#2563EB",
    ubo_enabled: true,
    launch_count: 4,
    last_used_at: 1733000000,
    revision: 2,
    created_at: 1732000000,
    updated_at: 1733000000,
    deleted_at: 1733100000,
    ...overrides,
  };
}

function makeTrashEntry(
  overrides: Partial<TrashProfileEntry> = {},
  profileOverrides: Partial<Profile> = {}
): TrashProfileEntry {
  return {
    profile: makeProfile(profileOverrides),
    deleted_at: 1733100000,
    expires_at: 1735692000,
    days_remaining: 24,
    size_bytes: 50_541_363, // ~48.2 MB
    ...overrides,
  };
}

describe("ExtensionsView", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    await i18n.changeLanguage("en-US");
    useUiStore.getState().clearToasts();
    mockPlatform.isTauriInvokeAvailable.mockReturnValue(false);
    mockPlatform.pickOpenFile.mockResolvedValue(null);
  });

  it("renders imported .xpi extensions with name, version, Gecko addon_id, and built-in uBO strip", async () => {
    const ext1 = makeExtension({
      id: "ext-1",
      name: "Cookie-Editor",
      version: "1.13.0",
      addon_id: "cookie-editor@cgagnier.ca",
      enabled_by_default: true,
    });
    const ext2 = makeExtension({
      id: "ext-2",
      name: "Dark Reader",
      version: "4.9.88",
      addon_id: "addon@darkreader.org",
      enabled_by_default: false,
    });
    mockApi.listExtensions.mockResolvedValue([ext1, ext2]);

    renderWithProviders(<ExtensionsView />);

    expect(await screen.findByText("Cookie-Editor")).toBeInTheDocument();
    expect(screen.getByText("1.13.0")).toBeInTheDocument();
    expect(screen.getByText("cookie-editor@cgagnier.ca")).toBeInTheDocument();

    expect(screen.getByText("Dark Reader")).toBeInTheDocument();
    expect(screen.getByText("4.9.88")).toBeInTheDocument();
    expect(screen.getByText("addon@darkreader.org")).toBeInTheDocument();

    expect(screen.getByTestId("extensions-count")).toHaveTextContent("2");
    const uboStrip = screen.getByTestId("extensions-ubo-strip");
    expect(within(uboStrip).getByText("Built-in uBlock Origin")).toBeInTheDocument();
    expect(within(uboStrip).getByText("uBO bundled")).toBeInTheDocument();
  });

  it("toggles default switch and calls api.setExtensionDefault(id, next)", async () => {
    const user = userEvent.setup();
    const ext = makeExtension({
      id: "ext-toggle",
      name: "Bitwarden",
      enabled_by_default: false,
    });
    mockApi.listExtensions.mockResolvedValue([ext]);
    mockApi.setExtensionDefault.mockResolvedValue({
      ...ext,
      enabled_by_default: true,
    });

    renderWithProviders(<ExtensionsView />);

    const toggle = await screen.findByTestId(
      "extension-default-switch-ext-toggle"
    );
    expect(toggle).toHaveAttribute("aria-checked", "false");

    await user.click(toggle);

    await waitFor(() => {
      expect(mockApi.setExtensionDefault).toHaveBeenCalledWith(
        "ext-toggle",
        true
      );
    });
  });

  it("rolls back switch and shows localized error toast when setExtensionDefault fails", async () => {
    const user = userEvent.setup();
    const ext = makeExtension({
      id: "ext-fail",
      name: "Broken Addon",
      enabled_by_default: false,
    });
    mockApi.listExtensions.mockResolvedValue([ext]);
    mockApi.setExtensionDefault.mockRejectedValue(
      new CfmAppError("EXTENSION_NOT_FOUND", { extension_id: "ext-fail" })
    );

    renderWithProviders(<ExtensionsView />);

    const toggle = await screen.findByTestId(
      "extension-default-switch-ext-fail"
    );
    await user.click(toggle);

    await waitFor(() => {
      expect(mockApi.setExtensionDefault).toHaveBeenCalledWith("ext-fail", true);
    });
    await waitFor(() => {
      expect(toggle).toHaveAttribute("aria-checked", "false");
    });

    const toasts = useUiStore.getState().toasts;
    expect(toasts.some((t) => t.tone === "danger" && t.message.includes("ext-fail"))).toBe(
      true
    );
  });

  it("imports .xpi via native file picker and calls api.importExtensionXpi(path)", async () => {
    const user = userEvent.setup();
    const imported = makeExtension({
      id: "ext-new",
      name: "SponsorBlock",
      version: "5.7.1",
      addon_id: "sponsorBlocker@ajay.app",
    });
    mockApi.listExtensions
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([imported]);
    mockPlatform.pickOpenFile.mockResolvedValue("/tmp/sponsorblock.xpi");
    mockApi.importExtensionXpi.mockResolvedValue(imported);

    renderWithProviders(<ExtensionsView />);

    expect(
      await screen.findByText("No custom extensions imported")
    ).toBeInTheDocument();

    await user.click(screen.getByTestId("extensions-import-btn"));

    await waitFor(() => {
      expect(mockPlatform.pickOpenFile).toHaveBeenCalledWith(
        expect.objectContaining({
          filters: [{ name: "Firefox Extension", extensions: ["xpi"] }],
        })
      );
      expect(mockApi.importExtensionXpi).toHaveBeenCalledWith(
        "/tmp/sponsorblock.xpi"
      );
    });

    expect(await screen.findByText("SponsorBlock")).toBeInTheDocument();
  });

  it("opens manual .xpi path modal fallback when pickOpenFile returns null and imports typed path", async () => {
    const user = userEvent.setup();
    const imported = makeExtension({
      id: "ext-manual",
      name: "Manual Addon",
      version: "2.0.0",
      addon_id: "manual@example.org",
    });
    mockApi.listExtensions
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([imported]);
    mockPlatform.pickOpenFile.mockResolvedValue(null);
    mockApi.importExtensionXpi.mockResolvedValue(imported);

    renderWithProviders(<ExtensionsView />);

    await screen.findByText("No custom extensions imported");
    await user.click(screen.getByTestId("extensions-import-btn"));

    const input = await screen.findByTestId("extension-xpi-path-input");
    await user.type(input, "/opt/addons/manual.xpi");
    await user.click(screen.getByTestId("extension-xpi-submit-btn"));

    await waitFor(() => {
      expect(mockApi.importExtensionXpi).toHaveBeenCalledWith(
        "/opt/addons/manual.xpi"
      );
    });
    expect(await screen.findByText("Manual Addon")).toBeInTheDocument();
  });

  it("confirms delete in dialog and calls api.deleteExtension(id)", async () => {
    const user = userEvent.setup();
    const ext = makeExtension({
      id: "ext-del",
      name: "Old Extension",
    });
    mockApi.listExtensions
      .mockResolvedValueOnce([ext])
      .mockResolvedValueOnce([]);
    mockApi.deleteExtension.mockResolvedValue(undefined);

    renderWithProviders(<ExtensionsView />);

    const deleteBtn = await screen.findByTestId("extension-delete-btn-ext-del");
    await user.click(deleteBtn);

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Delete Extension")).toBeInTheDocument();
    expect(
      within(dialog).getByText(/Old Extension/)
    ).toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: "Delete" }));

    await waitFor(() => {
      expect(mockApi.deleteExtension).toHaveBeenCalledWith("ext-del");
    });
  });

  it("keeps drafts separate and waits for confirmation after either Chromium picker", async () => {
    const user = userEvent.setup();
    mockApi.listExtensions.mockResolvedValue([]);
    mockPlatform.pickOpenFile.mockResolvedValueOnce("/tmp/tools.zip");
    mockPlatform.pickDirectory.mockResolvedValueOnce("/tmp/unpacked");
    mockApi.importChromiumExtension.mockResolvedValueOnce(makeExtension({ name: "Tools" }));
    renderWithProviders(<ExtensionsView />);

    await user.click(await screen.findByTestId("extensions-manual-path-btn"));
    const dialog = within(await screen.findByRole("dialog"));
    const input = dialog.getByRole("textbox", { name: "Extension path" });
    const submit = dialog.getByRole("button", { name: "Import" });
    const browse = () => dialog.getByRole("button", { name: "Browse..." });
    await user.type(input, "/tmp/firefox.xpi");
    await user.click(dialog.getByRole("radio", { name: "Chromium" }));
    expect(input).toHaveValue("");
    expect(submit).toBeDisabled();

    await user.click(browse());
    await user.click(await screen.findByRole("menuitem", { name: /Package/ }));
    await waitFor(() => expect(input).toHaveValue("/tmp/tools.zip"));
    await user.click(dialog.getByRole("radio", { name: "Firefox" }));
    expect(input).toHaveValue("/tmp/firefox.xpi");
    await user.click(dialog.getByRole("radio", { name: "Chromium" }));
    expect(input).toHaveValue("/tmp/tools.zip");

    await user.click(browse());
    await user.click(await screen.findByRole("menuitem", { name: /Unpacked Folder/ }));
    await waitFor(() => expect(input).toHaveValue("/tmp/unpacked"));
    expect(mockApi.importChromiumExtension).not.toHaveBeenCalled();
    expect(mockApi.importExtensionXpi).not.toHaveBeenCalled();
    await user.click(submit);
    await waitFor(() => expect(mockApi.importChromiumExtension).toHaveBeenCalledWith("/tmp/unpacked"));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("shows inline localized error on failed manual .xpi import and supports Browse button in modal", async () => {
    const user = userEvent.setup();
    mockApi.listExtensions.mockResolvedValue([]);
    mockPlatform.pickOpenFile.mockResolvedValueOnce("/tmp/picked-in-modal.xpi");
    mockApi.importExtensionXpi.mockRejectedValueOnce(
      new CfmAppError("INVALID_ADDON_MANIFEST", {
        reason: "missing browser_specific_settings.gecko.id",
      })
    );

    renderWithProviders(<ExtensionsView />);

    await screen.findByText("No custom extensions imported");
    await user.click(screen.getByTestId("extensions-manual-path-btn"));

    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Browse..." }));

    const input = screen.getByTestId("extension-xpi-path-input");
    await waitFor(() => {
      expect(input).toHaveValue("/tmp/picked-in-modal.xpi");
    });

    await user.click(screen.getByTestId("extension-xpi-submit-btn"));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Invalid or modified extension (missing browser_specific_settings.gecko.id)."
    );
  });

  it("strictly enforces CSP for extension icons (permits data:image/, falls back to Puzzle icon for relative and asset:// paths)", async () => {
    const extRelative = makeExtension({
      id: "ext-rel",
      name: "Relative Icon Addon",
      icon_rel_path: "extensions/ext-rel/icon.png",
    });
    const extAsset = makeExtension({
      id: "ext-asset",
      name: "Asset Protocol Addon",
      icon_rel_path: "asset://localhost/icon.png",
    });
    const extData = makeExtension({
      id: "ext-data",
      name: "Data URI Addon",
      icon_rel_path:
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    });
    mockApi.listExtensions.mockResolvedValue([extRelative, extAsset, extData]);

    renderWithProviders(<ExtensionsView dataRoot="/tmp/cfm-data" />);

    const relRow = await screen.findByTestId("extension-row-ext-rel");
    expect(within(relRow).queryByRole("img")).not.toBeInTheDocument();

    const assetRow = screen.getByTestId("extension-row-ext-asset");
    expect(within(assetRow).queryByRole("img")).not.toBeInTheDocument();

    const dataRow = screen.getByTestId("extension-row-ext-data");
    const img = within(dataRow).getByRole("img", { name: "Data URI Addon" });
    expect(img).toHaveAttribute(
      "src",
      expect.stringMatching(/^data:image\/png;base64,/)
    );
  });

  it("supports Chromium unpacked/CRX import, engine filter, Verify mismatch -> Trust Current Hash, and strict_integrity switch", async () => {
    const user = userEvent.setup();
    const ffExt = makeExtension({
      id: "ext-ff",
      name: "Firefox Addon",
      engine_kind: "camoufox",
      xpi_sha256: "aaaa1111bbbb2222cccc3333dddd4444",
    });
    const crExt = makeExtension({
      id: "ext-cr",
      addon_id: "chromium-mv3-wallet",
      name: "MV3 Wallet",
      engine_kind: "chromium",
      tree_sha256: "9999eeee8888dddd7777cccc6666bbbb",
      strict_integrity: false,
    });

    mockApi.listExtensions
      .mockResolvedValueOnce([ffExt, crExt])
      .mockResolvedValueOnce([
        ffExt,
        {
          ...crExt,
          tree_sha256: "11112222333344445555666677778888",
          strict_integrity: false,
        },
      ])
      .mockResolvedValue([
        ffExt,
        {
          ...crExt,
          tree_sha256: "11112222333344445555666677778888",
          strict_integrity: true,
        },
      ]);
    mockPlatform.pickDirectory.mockResolvedValueOnce("/opt/mv3-unpacked");
    mockApi.importChromiumExtension.mockResolvedValueOnce(crExt);
    mockApi.verifyExtensionIntegrity.mockResolvedValueOnce({
      extension_id: "ext-cr",
      state: "mismatch",
      expected_tree_sha256: "9999eeee8888dddd7777cccc6666bbbb",
      actual_tree_sha256: "11112222333344445555666677778888",
      xpi_sha256: null,
      strict_integrity: false,
      detail: "tree_sha256_mismatch",
    });
    mockApi.trustExtensionHash.mockResolvedValueOnce({
      ...crExt,
      tree_sha256: "11112222333344445555666677778888",
    });
    mockApi.setExtensionStrictIntegrity.mockResolvedValueOnce({
      ...crExt,
      strict_integrity: true,
    });

    renderWithProviders(<ExtensionsView />);

    expect(await screen.findByTestId("extension-row-ext-ff")).toBeInTheDocument();
    expect(screen.getByTestId("extension-row-ext-cr")).toBeInTheDocument();

    // Filter to Chromium only -> Firefox addon hidden
    await user.click(screen.getByTestId("extensions-filter-chromium"));
    expect(screen.queryByTestId("extension-row-ext-ff")).not.toBeInTheDocument();
    const crRow = screen.getByTestId("extension-row-ext-cr");

    // Verify -> mismatch -> reveals Trust Current Hash -> click trusts new hash
    await user.click(within(crRow).getByTestId("extension-verify-btn-ext-cr"));
    await waitFor(() => {
      expect(mockApi.verifyExtensionIntegrity).toHaveBeenCalledWith("ext-cr");
    });
    const trustBtn = await within(crRow).findByTestId("extension-trust-btn-ext-cr");
    await user.click(trustBtn);
    await waitFor(() => {
      expect(mockApi.trustExtensionHash).toHaveBeenCalledWith("ext-cr");
    });

    // Toggle strict_integrity switch
    await user.click(within(crRow).getByTestId("extension-strict-switch-ext-cr"));
    await waitFor(() => {
      expect(mockApi.setExtensionStrictIntegrity).toHaveBeenCalledWith(
        "ext-cr",
        true
      );
    });

    // Import Chromium unpacked folder via dropdown
    await user.click(screen.getByTestId("extensions-import-chromium-btn"));
    await user.click(await screen.findByTestId("extensions-import-chromium-dir"));
    await waitFor(() => {
      expect(mockApi.importChromiumExtension).toHaveBeenCalledWith(
        "/opt/mv3-unpacked"
      );
    });
  });
});

describe("TrashView", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    await i18n.changeLanguage("en-US");
    useUiStore.getState().clearToasts();
  });

  it("renders trashed profiles with 30-day countdown, amber highlight when <= 5 days, and size", async () => {
    const soonEntry = makeTrashEntry(
      {
        days_remaining: 3,
        size_bytes: 50_541_363, // 48.2 MB
      },
      {
        id: "prof-soon",
        name: "Expiring Profile",
        notes: "Needs review soon",
      }
    );
    const freshEntry = makeTrashEntry(
      {
        days_remaining: 24,
        size_bytes: 1_572_864, // 1.50 MB
      },
      {
        id: "prof-fresh",
        name: "Recent Profile",
        notes: "",
      }
    );
    mockApi.listTrashProfiles.mockResolvedValue([soonEntry, freshEntry]);

    renderWithProviders(<TrashView />);

    expect(
      screen.getByText(
        "Items in Trash are permanently deleted after 30 days."
      )
    ).toBeInTheDocument();

    expect(await screen.findByText("Expiring Profile")).toBeInTheDocument();
    expect(screen.getByText("Needs review soon")).toBeInTheDocument();
    expect(screen.getByText("48.2 MB")).toBeInTheDocument();

    const soonBadge = screen.getByTestId("trash-expiry-prof-soon");
    expect(soonBadge).toHaveTextContent("3d left");
    expect(soonBadge).toHaveAttribute("data-variant", "warn");
    expect(soonBadge.className).toContain("text-status-warn");

    const freshBadge = screen.getByTestId("trash-expiry-prof-fresh");
    expect(freshBadge).toHaveTextContent("24d left");
    expect(freshBadge).toHaveAttribute("data-variant", "neutral");
    expect(screen.getByText("1.50 MB")).toBeInTheDocument();
  });

  it("calls api.restoreTrashProfile when Restore is clicked and dismisses stale trash-undo toast", async () => {
    const user = userEvent.setup();
    const entry = makeTrashEntry({}, { id: "prof-restore", name: "Recovered Gmail" });
    mockApi.listTrashProfiles
      .mockResolvedValueOnce([entry])
      .mockResolvedValueOnce([]);
    mockApi.restoreTrashProfile.mockResolvedValue({
      ...entry.profile,
      deleted_at: null,
    });

    // Seed stale undo toast from ProfilesView soft-delete
    useUiStore.getState().pushToast({
      message: 'Moved "Recovered Gmail" to Trash.',
      actionLabel: "Undo",
      onAction: () => {},
      tags: ["trash-undo", "trash-undo:prof-restore"],
    });

    renderWithProviders(<TrashView />);

    const restoreBtn = await screen.findByTestId(
      "trash-restore-btn-prof-restore"
    );
    await user.click(restoreBtn);

    await waitFor(() => {
      expect(mockApi.restoreTrashProfile).toHaveBeenCalledWith("prof-restore");
    });

    const toasts = useUiStore.getState().toasts;
    expect(toasts.some((t) => t.message.includes("Recovered Gmail") && t.tone === "success")).toBe(
      true
    );
    expect(toasts.some((t) => t.tags?.includes("trash-undo:prof-restore"))).toBe(
      false
    );
  });

  it("opens confirmation dialog and calls api.purgeTrashProfile on Delete Permanently", async () => {
    const user = userEvent.setup();
    const entry = makeTrashEntry({}, { id: "prof-purge", name: "Burner Profile" });
    mockApi.listTrashProfiles
      .mockResolvedValueOnce([entry])
      .mockResolvedValueOnce([]);
    mockApi.purgeTrashProfile.mockResolvedValue(undefined);

    renderWithProviders(<TrashView />);

    const purgeBtn = await screen.findByTestId("trash-purge-btn-prof-purge");
    await user.click(purgeBtn);

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Burner Profile/)).toBeInTheDocument();

    await user.click(
      within(dialog).getByRole("button", { name: "Delete Permanently" })
    );

    await waitFor(() => {
      expect(mockApi.purgeTrashProfile).toHaveBeenCalledWith("prof-purge");
    });
  });

  it("opens confirmation dialog and calls api.emptyTrash on Empty Trash", async () => {
    const user = userEvent.setup();
    const entry = makeTrashEntry({}, { id: "prof-empty-1", name: "Old Profile" });
    mockApi.listTrashProfiles
      .mockResolvedValueOnce([entry])
      .mockResolvedValueOnce([]);
    mockApi.emptyTrash.mockResolvedValue(1);

    // Seed stale undo toast; emptying Trash must clear it
    useUiStore.getState().pushToast({
      message: 'Moved "Old Profile" to Trash.',
      actionLabel: "Undo",
      onAction: () => {},
      tags: ["trash-undo", "trash-undo:prof-empty-1"],
    });

    renderWithProviders(<TrashView />);

    await screen.findByText("Old Profile");
    const emptyBtn = screen.getByTestId("trash-empty-btn");
    expect(emptyBtn).not.toBeDisabled();

    await user.click(emptyBtn);

    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText(/Permanently delete all 1 profile/)
    ).toBeInTheDocument();

    await user.click(
      within(dialog).getByRole("button", { name: "Empty Trash" })
    );

    await waitFor(() => {
      expect(mockApi.emptyTrash).toHaveBeenCalledTimes(1);
    });
    expect(
      useUiStore.getState().toasts.some((t) => t.tags?.includes("trash-undo"))
    ).toBe(false);
  });

  it("disables Empty Trash when empty and supports Cleanup Expired", async () => {
    const user = userEvent.setup();
    mockApi.listTrashProfiles.mockResolvedValue([]);
    mockApi.cleanupExpiredTrash.mockResolvedValue({
      purged_ids: ["old-1", "old-2"],
      purged_count: 2,
    });

    renderWithProviders(<TrashView />);

    expect(await screen.findByText("Trash is empty")).toBeInTheDocument();
    expect(screen.getByTestId("trash-empty-btn")).toBeDisabled();

    await user.click(screen.getByTestId("trash-cleanup-expired-btn"));

    await waitFor(() => {
      expect(mockApi.cleanupExpiredTrash).toHaveBeenCalledTimes(1);
    });
    expect(
      useUiStore
        .getState()
        .toasts.some((t) => t.message.includes("Removed 2 expired profile"))
    ).toBe(true);
  });

  it("renders Expires today warn badge for 0 days remaining and dash for null size_bytes", async () => {
    const expiringToday = makeTrashEntry(
      {
        days_remaining: 0,
        size_bytes: null,
      },
      {
        id: "prof-zero",
        name: "Expiring Today Profile",
        status_badge: "Archived",
      }
    );
    mockApi.listTrashProfiles.mockResolvedValue([expiringToday]);

    renderWithProviders(<TrashView />);

    expect(await screen.findByText("Expiring Today Profile")).toBeInTheDocument();
    expect(screen.getByText("Archived")).toBeInTheDocument();

    const badge = screen.getByTestId("trash-expiry-prof-zero");
    expect(badge).toHaveTextContent("Expires today");
    expect(badge).toHaveAttribute("data-variant", "warn");

    const row = screen.getByTestId("trash-row-prof-zero");
    expect(within(row).getByText("—")).toBeInTheDocument();
  });
});
