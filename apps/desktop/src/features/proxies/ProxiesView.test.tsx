import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createEvent,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui";
import i18n from "@/i18n";
import {
  api,
  CfmAppError,
  type BatchImportProxyResult,
  type ProfileListItem,
  type ProxyHealthReport,
  type ProxyNode,
  type ProxyUsage,
} from "@/lib/api";
import { parseProxyPaste } from "@/lib/proxyPaste";
import { useUiStore } from "@/stores/uiStore";
import { ProxiesView } from "./ProxiesView";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      listProxies: vi.fn(),
      listProfiles: vi.fn(),
      getProxyUsage: vi.fn(),
      upsertProxy: vi.fn(),
      deleteProxy: vi.fn(),
      batchImportProxies: vi.fn(),
      checkProxy: vi.fn(),
      checkAllProxies: vi.fn(),
    },
  };
});

const mockedApi = vi.mocked(api);

const NOW_MS = Date.now();

const SAMPLE_PROXIES: ProxyNode[] = [
  {
    id: "proxy-us-1",
    name: "US East Residential",
    protocol: "socks5",
    host: "198.51.100.4",
    port: 1080,
    username: "alice",
    has_password: true,
    last_exit_ip: "198.51.100.4",
    last_country: "US",
    last_city: "New York",
    last_timezone: "America/New_York",
    last_latitude: 40.7128,
    last_longitude: -74.006,
    last_latency_ms: 42,
    health_status: "ok",
    last_checked_at: NOW_MS - 120_000,
    revision: 1,
    created_at: NOW_MS - 86_400_000,
    updated_at: NOW_MS - 120_000,
    deleted_at: null,
  },
  {
    id: "proxy-de-2",
    name: "Frankfurt Static",
    protocol: "http",
    host: "192.0.2.88",
    port: 8080,
    username: null,
    has_password: false,
    last_exit_ip: "192.0.2.88",
    last_country: "DE",
    last_city: "Frankfurt",
    last_timezone: "Europe/Berlin",
    last_latitude: 50.1109,
    last_longitude: 8.6821,
    last_latency_ms: 118,
    health_status: "warn",
    last_checked_at: NOW_MS - 600_000,
    revision: 1,
    created_at: NOW_MS - 86_400_000,
    updated_at: NOW_MS - 600_000,
    deleted_at: null,
  },
  {
    id: "proxy-jp-3",
    name: "",
    protocol: "https",
    host: "203.0.113.19",
    port: 3128,
    username: null,
    has_password: false,
    last_exit_ip: null,
    last_country: null,
    last_city: null,
    last_timezone: null,
    last_latitude: null,
    last_longitude: null,
    last_latency_ms: null,
    health_status: "unchecked",
    last_checked_at: null,
    revision: 1,
    created_at: NOW_MS - 86_400_000,
    updated_at: NOW_MS - 86_400_000,
    deleted_at: null,
  },
];

function makeProfile(id: string, name: string, proxyId: string | null): ProfileListItem {
  return {
    id,
    name,
    group_id: null,
    proxy_id: proxyId,
    kernel_version: null,
    startup_urls: [],
    notes: "",
    status_badge: null,
    color: null,
    ubo_enabled: true,
    launch_count: 0,
    last_used_at: null,
    revision: 1,
    created_at: NOW_MS - 86_400_000,
    updated_at: NOW_MS - 86_400_000,
    deleted_at: null,
    runtime_status: "idle",
    preset_id: "win11-rtx3060",
    target_os: "windows",
    device_label: "Windows 11 · RTX 3060",
    gpu_summary: "RTX 3060",
    primary_email: null,
    has_totp: false,
    tag_ids: [],
  };
}

const SAMPLE_PROFILES: ProfileListItem[] = [
  makeProfile("prof-1", "Personal Gmail", "proxy-us-1"),
  makeProfile("prof-2", "Ads Manager #02", "proxy-us-1"),
  makeProfile("prof-3", "Cloud Console", "proxy-de-2"),
];

function renderProxiesView() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <TooltipProvider delayDuration={0}>
        <ProxiesView />
      </TooltipProvider>
    </QueryClientProvider>
  );
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  vi.clearAllMocks();
  window.localStorage.clear();
  useUiStore.setState({ proxiesViewMode: "grid" });
  useUiStore.getState().clearProxyBatchCheck();
  useUiStore.getState().clearToasts();

  mockedApi.listProxies.mockResolvedValue(SAMPLE_PROXIES);
  mockedApi.listProfiles.mockResolvedValue(SAMPLE_PROFILES);
  mockedApi.getProxyUsage.mockImplementation(async (id: string): Promise<ProxyUsage> => {
    const bound = SAMPLE_PROFILES.filter((p) => p.proxy_id === id);
    return {
      proxy_id: id,
      count: bound.length,
      profile_ids: bound.map((p) => p.id),
      profile_names: bound.map((p) => p.name),
    };
  });
});

afterEach(() => {
  useUiStore.getState().clearProxyBatchCheck();
  useUiStore.getState().clearToasts();
});

describe("ProxiesView", () => {
  it("renders Clash-style proxy cards by default and toggles cleanly to borderless table", async () => {
    renderProxiesView();

    expect(await screen.findByTestId("proxies-card-grid")).toBeInTheDocument();
    const usRow = screen.getByTestId("proxy-row-proxy-us-1");
    expect(within(usRow).getByText("US East Residential")).toBeInTheDocument();
    expect(within(usRow).getByText("SOCKS5")).toBeInTheDocument();
    expect(within(usRow).getByLabelText("Auth")).toBeInTheDocument();
    expect(within(usRow).getByText("198.51.100.4:1080")).toBeInTheDocument();
    expect(within(usRow).getByText("198.51.100.4")).toBeInTheDocument();
    expect(
      within(usRow).getByText("New York, US · America/New_York")
    ).toBeInTheDocument();
    expect(within(usRow).getByText("Healthy")).toBeInTheDocument();
    expect(within(usRow).getByText("42ms")).toBeInTheDocument();
    expect(usRow.className).toContain("cfm-studio-card");

    const deRow = screen.getByTestId("proxy-row-proxy-de-2");
    expect(within(deRow).getByText("HTTP")).toBeInTheDocument();
    expect(within(deRow).getByText("192.0.2.88:8080")).toBeInTheDocument();
    expect(
      within(deRow).getByText("Frankfurt, DE · Europe/Berlin")
    ).toBeInTheDocument();
    expect(within(deRow).getByText("Warning")).toBeInTheDocument();
    expect(within(deRow).getByText("118ms")).toBeInTheDocument();

    // Blank proxy name falls back cleanly to host:port
    const jpRow = screen.getByTestId("proxy-row-proxy-jp-3");
    expect(within(jpRow).getByText("HTTPS")).toBeInTheDocument();
    expect(within(jpRow).getAllByText("203.0.113.19:3128").length).toBeGreaterThanOrEqual(1);
    expect(within(jpRow).getByText("Unchecked")).toBeInTheDocument();
    expect(within(jpRow).getByText("Unused")).toBeInTheDocument();

    // Row counter reflects total & filtered count cleanly
    expect(screen.getByTestId("proxies-row-count")).toHaveTextContent("3 of 3");

    // Toggle to borderless table view and verify table headers + Auth badge
    fireEvent.click(screen.getByTestId("proxies-layout-table"));
    expect(screen.getByText("Name / Endpoint")).toBeInTheDocument();
    expect(
      within(screen.getByTestId("proxy-row-proxy-us-1")).getByText("Auth")
    ).toBeInTheDocument();
    // Switch back to card grid
    fireEvent.click(screen.getByTestId("proxies-layout-grid"));
    expect(screen.getByTestId("proxies-card-grid")).toBeInTheDocument();

    // Search filters rows by city/host/name
    const searchInput = screen.getByTestId("proxies-search-input");
    fireEvent.change(searchInput, { target: { value: "Frankfurt" } });
    expect(screen.queryByTestId("proxy-row-proxy-us-1")).not.toBeInTheDocument();
    expect(screen.getByTestId("proxy-row-proxy-de-2")).toBeInTheDocument();
    expect(screen.getByTestId("proxies-row-count")).toHaveTextContent("1 of 3");
    expect(screen.getByTestId("proxies-clear-filters-inline")).toBeInTheDocument();

    // Non-matching search displays minimalist empty state & clear action
    fireEvent.change(searchInput, { target: { value: "nonexistent-node" } });
    expect(screen.getByText("No matching proxies")).toBeInTheDocument();
    expect(screen.getByTestId("proxies-row-count")).toHaveTextContent("0 of 3");
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByTestId("proxy-row-proxy-us-1")).toBeInTheDocument();
  });

  it("shows bound profile occupancy, non-blocking yellow reuse advisory for >=2 profiles, and hydrates popover via getProxyUsage", async () => {
    mockedApi.getProxyUsage.mockResolvedValueOnce({
      proxy_id: "proxy-us-1",
      count: 2,
      profile_ids: ["prof-1", "prof-2"],
      profile_names: ["Personal Gmail", "Ads Manager #02"],
    });

    renderProxiesView();

    const usRow = await screen.findByTestId("proxy-row-proxy-us-1");
    // Amber non-blocking reuse advisory badge when >= 2 profiles share the proxy
    const warnBadge = within(usRow).getByTestId("proxy-reuse-warning-proxy-us-1");
    expect(warnBadge).toHaveTextContent("Shared by 2 profiles");
    expect(warnBadge.className).toContain("status-warn");

    // Non-blocking: Check / Edit / Delete remain fully interactive
    expect(within(usRow).getByTestId("proxy-check-btn-proxy-us-1")).toBeEnabled();
    expect(within(usRow).getByTestId("proxy-edit-btn-proxy-us-1")).toBeEnabled();
    expect(within(usRow).getByTestId("proxy-delete-btn-proxy-us-1")).toBeEnabled();

    // Single-bound proxy shows count without amber warning
    const deRow = screen.getByTestId("proxy-row-proxy-de-2");
    expect(within(deRow).getByText("1 profile")).toBeInTheDocument();
    expect(
      within(deRow).queryByTestId("proxy-reuse-warning-proxy-de-2")
    ).not.toBeInTheDocument();

    // Clicking bound profiles badge opens popover and calls authoritative getProxyUsage
    fireEvent.click(screen.getByTestId("proxy-bound-trigger-proxy-us-1"));

    const popover = await screen.findByTestId("proxy-usage-popover-proxy-us-1");
    await waitFor(() => {
      expect(mockedApi.getProxyUsage).toHaveBeenCalledWith("proxy-us-1");
    });
    expect(within(popover).getByText("Personal Gmail")).toBeInTheDocument();
    expect(within(popover).getByText("Ads Manager #02")).toBeInTheDocument();
    expect(
      within(popover).getByText(
        "Shared by 2 profiles: Personal Gmail, Ads Manager #02"
      )
    ).toBeInTheDocument();
  });

  it("opens BatchProxyImportModal, submits multiline list, and displays imported count, duplicates, and per-line parse errors", async () => {
    const batchResult: BatchImportProxyResult = {
      imported: [
        {
          ...SAMPLE_PROXIES[0],
          id: "proxy-new-1",
          name: "198.51.100.9:1080",
          host: "198.51.100.9",
          port: 1080,
        },
        {
          ...SAMPLE_PROXIES[1],
          id: "proxy-new-2",
          name: "203.0.113.55:8080",
          host: "203.0.113.55",
          port: 8080,
        },
      ],
      duplicates: 1,
      errors: [
        {
          line_number: 4,
          error: {
            code: "INVALID_PROXY_FORMAT",
            params: { line: "4", reason: "invalid_port" },
          },
        },
      ],
    };
    mockedApi.batchImportProxies.mockResolvedValueOnce(batchResult);

    renderProxiesView();
    await screen.findByTestId("proxy-row-proxy-us-1");

    fireEvent.click(screen.getByTestId("proxies-batch-import-btn"));
    const modal = await screen.findByTestId("batch-proxy-import-modal");

    const rawInput = [
      "# Residential batch",
      "socks5://user:pass@198.51.100.9:1080",
      "203.0.113.55:8080:user:pass",
      "bad-proxy:99999",
      "192.0.2.88:8080",
    ].join("\n");

    const textarea = within(modal).getByTestId("batch-proxy-import-textarea");
    fireEvent.change(textarea, { target: { value: rawInput } });

    fireEvent.click(within(modal).getByRole("button", { name: "Import Proxies" }));

    await waitFor(() => {
      expect(mockedApi.batchImportProxies).toHaveBeenCalledWith(rawInput);
    });

    expect(
      await within(modal).findByTestId("batch-import-count")
    ).toHaveTextContent("Imported: 2");
    expect(within(modal).getByTestId("batch-duplicates-count")).toHaveTextContent(
      "Duplicates skipped: 1"
    );

    const errTable = within(modal).getByTestId("batch-import-errors-table");
    expect(within(errTable).getByText("Line 4")).toBeInTheDocument();
    expect(
      within(errTable).getByText(/invalid proxy format \(invalid_port\)/i)
    ).toBeInTheDocument();
  });

  it("invokes single proxy check and Check All with live inline progress bar", async () => {
    const checkReport: ProxyHealthReport = {
      proxy_id: "proxy-jp-3",
      exit_ip: "203.0.113.19",
      country: "JP",
      city: "Tokyo",
      timezone: "Asia/Tokyo",
      latitude: 35.6762,
      longitude: 139.6503,
      latency_ms: 28,
      health_status: "ok",
      checked_at: NOW_MS,
    };
    mockedApi.checkProxy.mockResolvedValueOnce(checkReport);

    let resolveCheckAll!: (reports: ProxyHealthReport[]) => void;
    mockedApi.checkAllProxies.mockImplementationOnce(
      () =>
        new Promise<ProxyHealthReport[]>((resolve) => {
          resolveCheckAll = resolve;
        })
    );

    renderProxiesView();
    await screen.findByTestId("proxy-row-proxy-jp-3");

    // 1. Single proxy Check
    fireEvent.click(screen.getByTestId("proxy-check-btn-proxy-jp-3"));
    await waitFor(() => {
      expect(mockedApi.checkProxy).toHaveBeenCalledWith("proxy-jp-3");
    });

    // 2. Check All + live inline progress bar from uiStore.proxyBatchCheck
    fireEvent.click(screen.getByTestId("proxies-check-all-btn"));
    await waitFor(() => {
      expect(mockedApi.checkAllProxies).toHaveBeenCalledTimes(1);
    });

    useUiStore.getState().updateProxyBatchCheck({
      batch_id: "batch-1",
      completed: 2,
      total: 3,
      proxy_id: "proxy-de-2",
      health_status: "ok",
      latency_ms: 55,
      exit_ip: "192.0.2.88",
      country: "DE",
      city: "Frankfurt",
      timezone: "Europe/Berlin",
    });

    const progressStrip = await screen.findByTestId("proxies-check-all-progress");
    expect(within(progressStrip).getByText("Checking 2/3")).toBeInTheDocument();
    expect(within(progressStrip).getByText("67%")).toBeInTheDocument();

    resolveCheckAll([checkReport]);
    await waitFor(() => {
      expect(
        screen.queryByTestId("proxies-check-all-progress")
      ).not.toBeInTheDocument();
    });
  });

  it("validates and submits Add, Edit (including clearing name & credentials), and Delete proxy actions", async () => {
    mockedApi.upsertProxy.mockImplementation(async (req) => ({
      ...SAMPLE_PROXIES[0],
      id: req.id ?? "proxy-created-1",
      name: req.name ?? `${req.host}:${req.port}`,
      protocol: req.protocol,
      host: req.host,
      port: req.port,
      username: req.username ?? null,
      has_password: Boolean(req.password),
    }));
    mockedApi.deleteProxy.mockResolvedValueOnce(undefined);

    renderProxiesView();
    await screen.findByTestId("proxy-row-proxy-us-1");

    // 1. Add Proxy validation + submit
    fireEvent.click(screen.getByTestId("proxies-add-btn"));
    const addModal = await screen.findByTestId("proxy-form-modal");

    // Empty host fails validation without calling backend
    fireEvent.click(within(addModal).getByRole("button", { name: "Save" }));
    expect(await within(addModal).findByTestId("proxy-form-error")).toBeInTheDocument();
    expect(mockedApi.upsertProxy).not.toHaveBeenCalled();

    // Invalid port (>65535) fails validation
    fireEvent.change(within(addModal).getByLabelText("Host / IP"), {
      target: { value: "10.0.0.5" },
    });
    fireEvent.change(within(addModal).getByLabelText("Port"), {
      target: { value: "70000" },
    });
    fireEvent.click(within(addModal).getByRole("button", { name: "Save" }));
    expect(within(addModal).getByTestId("proxy-form-error")).toHaveTextContent(
      /1-65535/
    );
    expect(mockedApi.upsertProxy).not.toHaveBeenCalled();

    // Valid add submits cleanly
    fireEvent.change(within(addModal).getByLabelText("Display Name"), {
      target: { value: "Singapore Node" },
    });
    fireEvent.change(within(addModal).getByLabelText("Port"), {
      target: { value: "1080" },
    });
    fireEvent.change(within(addModal).getByLabelText("Username"), {
      target: { value: "sguser" },
    });
    fireEvent.change(within(addModal).getByLabelText("Password"), {
      target: { value: "s3cret" },
    });
    fireEvent.click(within(addModal).getByRole("button", { name: "Save" }));

    await waitFor(() => {
      expect(mockedApi.upsertProxy).toHaveBeenCalledWith({
        name: "Singapore Node",
        protocol: "http",
        host: "10.0.0.5",
        port: 1080,
        username: "sguser",
        password: "s3cret",
      });
    });

    // 2. Edit Proxy respects tri-state patch semantics & allows clearing Display Name back to host:port
    fireEvent.click(screen.getByTestId("proxy-edit-btn-proxy-us-1"));
    const editModal = await screen.findByTestId("proxy-form-modal");

    fireEvent.change(within(editModal).getByLabelText("Display Name"), {
      target: { value: "" },
    });
    fireEvent.change(within(editModal).getByLabelText("Username"), {
      target: { value: "" },
    });
    fireEvent.click(within(editModal).getByLabelText("Clear stored password"));
    fireEvent.click(within(editModal).getByRole("button", { name: "Save" }));

    await waitFor(() => {
      expect(mockedApi.upsertProxy).toHaveBeenLastCalledWith({
        id: "proxy-us-1",
        name: "198.51.100.4:1080",
        protocol: "socks5",
        host: "198.51.100.4",
        port: 1080,
        username: null,
        clear_password: true,
      });
    });

    // 3. Delete bound proxy shows warning confirmation and invokes deleteProxy
    fireEvent.click(screen.getByTestId("proxy-delete-btn-proxy-us-1"));
    const confirmDialog = await screen.findByRole("dialog");
    expect(
      within(confirmDialog).getByText(/2 bound profile\(s\) will be switched to Direct/)
    ).toBeInTheDocument();
    fireEvent.click(within(confirmDialog).getByRole("button", { name: "Delete" }));

    await waitFor(() => {
      expect(mockedApi.deleteProxy).toHaveBeenCalledWith("proxy-us-1");
    });
  });

  it("displays localized inline error in ProxyFormModal when backend rejects upsertProxy", async () => {
    mockedApi.upsertProxy.mockRejectedValueOnce(
      new CfmAppError("VAULT_LOCKED")
    );

    renderProxiesView();
    await screen.findByTestId("proxy-row-proxy-us-1");

    fireEvent.click(screen.getByTestId("proxies-add-btn"));
    const modal = await screen.findByTestId("proxy-form-modal");

    fireEvent.change(within(modal).getByLabelText("Host / IP"), {
      target: { value: "198.51.100.99" },
    });
    fireEvent.change(within(modal).getByLabelText("Port"), {
      target: { value: "8080" },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Save" }));

    const errBanner = await within(modal).findByTestId("proxy-form-error");
    expect(errBanner).toHaveTextContent(/Vault is locked/i);
  });

  it("keeps unchanged username and password omitted on Edit Proxy submit (tri-state keep)", async () => {
    mockedApi.upsertProxy.mockResolvedValueOnce(SAMPLE_PROXIES[0]);

    renderProxiesView();
    await screen.findByTestId("proxy-row-proxy-us-1");

    fireEvent.click(screen.getByTestId("proxy-edit-btn-proxy-us-1"));
    const editModal = await screen.findByTestId("proxy-form-modal");

    // Edit display name only, leave username ("alice") and password blank
    fireEvent.change(within(editModal).getByLabelText("Display Name"), {
      target: { value: "US East Renamed" },
    });
    fireEvent.click(within(editModal).getByRole("button", { name: "Save" }));

    await waitFor(() => {
      expect(mockedApi.upsertProxy).toHaveBeenCalledWith({
        id: "proxy-us-1",
        name: "US East Renamed",
        protocol: "socks5",
        host: "198.51.100.4",
        port: 1080,
      });
    });

    const sentPayload = mockedApi.upsertProxy.mock.calls[0]?.[0];
    expect("username" in sentPayload).toBe(false);
    expect("password" in sentPayload).toBe(false);
    expect("clear_password" in sentPayload).toBe(false);
  });

  it("renders minimalist EmptyState when no proxies exist", async () => {
    mockedApi.listProxies.mockResolvedValueOnce([]);
    mockedApi.listProfiles.mockResolvedValueOnce([]);

    renderProxiesView();

    expect(await screen.findByText("No proxies configured")).toBeInTheDocument();
    expect(screen.getByTestId("proxies-check-all-btn")).toBeDisabled();
  });

  it("toggles password visibility in ProxyFormModal and filters proxies by health status", async () => {
    renderProxiesView();
    await screen.findByTestId("proxy-row-proxy-us-1");

    // Health filter Select -> Warning
    const filterTrigger = screen.getByTestId("proxies-health-filter");
    fireEvent.click(filterTrigger);
    const warnOption = await screen.findByRole("option", { name: "Warning" });
    fireEvent.click(warnOption);

    expect(screen.queryByTestId("proxy-row-proxy-us-1")).not.toBeInTheDocument();
    expect(screen.getByTestId("proxy-row-proxy-de-2")).toBeInTheDocument();
    expect(screen.queryByTestId("proxy-row-proxy-jp-3")).not.toBeInTheDocument();

    // Password eye toggle inside Add Proxy modal
    fireEvent.click(screen.getByTestId("proxies-add-btn"));
    const modal = await screen.findByTestId("proxy-form-modal");
    const passwordInput = within(modal).getByLabelText("Password");
    expect(passwordInput).toHaveAttribute("type", "password");

    fireEvent.click(within(modal).getByRole("button", { name: "Show password" }));
    expect(passwordInput).toHaveAttribute("type", "text");

    fireEvent.click(within(modal).getByRole("button", { name: "Hide password" }));
    expect(passwordInput).toHaveAttribute("type", "password");
  });

  it("smart-pastes proxy endpoints into ProxyFormModal, preserves protocol when omitted, clears clearPassword, and never leaks passwords", async () => {
    mockedApi.upsertProxy.mockImplementation(async (req) => ({
      ...SAMPLE_PROXIES[0],
      id: req.id ?? "proxy-pasted-1",
      name: req.name ?? `${req.host}:${req.port}`,
      protocol: req.protocol,
      host: req.host,
      port: req.port,
      username: req.username ?? null,
      has_password: Boolean(req.password),
    }));

    const dispatchPaste = (target: HTMLElement, text: string) => {
      const event = createEvent.paste(target, {
        clipboardData: {
          getData: (type: string) => (type === "text/plain" ? text : ""),
        },
      });
      fireEvent(target, event);
      return event;
    };

    renderProxiesView();
    await screen.findByTestId("proxy-row-proxy-us-1");

    fireEvent.click(screen.getByTestId("proxies-add-btn"));
    const modal = await screen.findByTestId("proxy-form-modal");
    const protocolTrigger = within(modal).getByLabelText("Protocol");
    const hostInput = within(modal).getByLabelText("Host / IP");
    const portInput = within(modal).getByLabelText("Port");
    const usernameInput = within(modal).getByLabelText("Username");
    const passwordInput = within(modal).getByLabelText("Password");

    // 1. Bare IPv6 must NOT be hijacked
    const bareV6Event = dispatchPaste(hostInput, "2001:db8::1");
    expect(bareV6Event.defaultPrevented).toBe(false);
    expect(portInput).toHaveValue("");
    expect(useUiStore.getState().toasts).toHaveLength(0);

    // 2. Invalid port must NOT be intercepted or auto-filled
    const badPortEvent = dispatchPaste(hostInput, "http://u:p@198.51.100.4:99999");
    expect(badPortEvent.defaultPrevented).toBe(false);
    expect(hostInput).toHaveValue("");
    expect(portInput).toHaveValue("");
    expect(useUiStore.getState().toasts).toHaveLength(0);

    // 3. socks5h:// normalizes to socks5 and populates fields without leaking password into toast
    const socksEvent = dispatchPaste(
      hostInput,
      "socks5h://alice:s3cretValue@proxy.example.com:1080"
    );
    expect(socksEvent.defaultPrevented).toBe(true);
    expect(protocolTrigger).toHaveTextContent("SOCKS5");
    expect(hostInput).toHaveValue("proxy.example.com");
    expect(portInput).toHaveValue("1080");
    expect(usernameInput).toHaveValue("alice");
    expect(passwordInput).toHaveValue("s3cretValue");
    const lastToast = useUiStore.getState().toasts.at(-1);
    expect(lastToast?.message).toBe("Proxy fields auto-filled from pasted string.");
    expect(lastToast?.message).not.toContain("s3cretValue");

    // 4. host:port:user:pass preserves current protocol (SOCKS5) and colons inside password
    const colonEvent = dispatchPaste(
      hostInput,
      "198.51.100.7:8080:carol:pa:ss:word"
    );
    expect(colonEvent.defaultPrevented).toBe(true);
    expect(protocolTrigger).toHaveTextContent("SOCKS5");
    expect(hostInput).toHaveValue("198.51.100.7");
    expect(portInput).toHaveValue("8080");
    expect(usernameInput).toHaveValue("carol");
    expect(passwordInput).toHaveValue("pa:ss:word");

    // 5. Bracketed IPv6 [::1]:8080:u:p unbrackets to ::1
    const v6Event = dispatchPaste(hostInput, "[::1]:8080:u:p");
    expect(v6Event.defaultPrevented).toBe(true);
    expect(hostInput).toHaveValue("::1");
    expect(portInput).toHaveValue("8080");
    expect(usernameInput).toHaveValue("u");
    expect(passwordInput).toHaveValue("p");

    // 6. http:// with percent-encoded password switches protocol to HTTP and decodes credentials
    const httpEvent = dispatchPaste(
      hostInput,
      "http://bob:p%40ss%3Aw0rd@198.51.100.4:3128"
    );
    expect(httpEvent.defaultPrevented).toBe(true);
    expect(protocolTrigger).toHaveTextContent("HTTP");
    expect(hostInput).toHaveValue("198.51.100.4");
    expect(portInput).toHaveValue("3128");
    expect(usernameInput).toHaveValue("bob");
    expect(passwordInput).toHaveValue("p@ss:w0rd");

    // Manual HTTP Basic Auth username containing ':' is blocked on submit
    fireEvent.change(usernameInput, { target: { value: "bad:user" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Save" }));
    expect(within(modal).getByTestId("proxy-form-error")).toHaveTextContent(
      /invalid_credentials/
    );
    expect(mockedApi.upsertProxy).not.toHaveBeenCalled();

    // Fix username and submit cleanly
    fireEvent.change(usernameInput, { target: { value: "bob" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Save" }));
    await waitFor(() => {
      expect(mockedApi.upsertProxy).toHaveBeenCalledWith({
        protocol: "http",
        host: "198.51.100.4",
        port: 3128,
        username: "bob",
        password: "p@ss:w0rd",
      });
    });

    // 7. Edit mode: smart-pasting credentials resets clearPassword checkbox
    fireEvent.click(screen.getByTestId("proxy-edit-btn-proxy-us-1"));
    const editModal = await screen.findByTestId("proxy-form-modal");
    const clearCheckbox = within(editModal).getByLabelText("Clear stored password");
    fireEvent.click(clearCheckbox);
    expect(clearCheckbox).toBeChecked();

    const editPaste = dispatchPaste(
      within(editModal).getByLabelText("Host / IP"),
      "https://dave:new%40pw@203.0.113.55:8443"
    );
    expect(editPaste.defaultPrevented).toBe(true);
    expect(clearCheckbox).not.toBeChecked();
    expect(within(editModal).getByLabelText("Password")).toBeEnabled();
    expect(within(editModal).getByLabelText("Password")).toHaveValue("new@pw");

    fireEvent.click(within(editModal).getByRole("button", { name: "Save" }));
    await waitFor(() => {
      expect(mockedApi.upsertProxy).toHaveBeenLastCalledWith({
        id: "proxy-us-1",
        name: "US East Residential",
        protocol: "https",
        host: "203.0.113.55",
        port: 8443,
        username: "dave",
        password: "new@pw",
      });
    });
  });

  it("keeps row selection synced across Grid and Table views with context menu and invalidates queries on partial batch delete failure", async () => {
    mockedApi.deleteProxy
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new CfmAppError("VAULT_LOCKED"));

    renderProxiesView();
    const usCard = await screen.findByTestId("proxy-row-proxy-us-1");

    // Select first proxy in Grid view, switch to Table view, verify checkbox stays synced
    fireEvent.click(within(usCard).getByLabelText("US East Residential"));
    const dock = await screen.findByTestId("proxies-floating-dock");
    expect(dock.parentElement?.className).toContain("bottom-[44px]");

    fireEvent.click(screen.getByTestId("proxies-layout-table"));
    const usRow = screen.getByTestId("proxy-row-proxy-us-1");
    expect(within(usRow).getByLabelText("US East Residential")).toBeChecked();

    // Select second proxy in Table view via row checkbox
    const deRow = screen.getByTestId("proxy-row-proxy-de-2");
    fireEvent.click(within(deRow).getByLabelText("Frankfurt Static"));
    expect(within(deRow).getByLabelText("Frankfurt Static")).toBeChecked();

    // Right-click row opens context menu in Table view
    fireEvent.contextMenu(usRow);
    expect(await screen.findByText("Copy host:port")).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });

    // Trigger Batch Delete: 1st succeeds, 2nd fails -> invalidates proxies query & retains only failed ID selected
    mockedApi.listProxies.mockClear();
    fireEvent.click(within(dock).getByRole("button", { name: "Delete" }));
    const confirmDialog = await screen.findByRole("dialog");
    fireEvent.click(within(confirmDialog).getByRole("button", { name: "Delete" }));

    await waitFor(() => {
      expect(mockedApi.deleteProxy).toHaveBeenCalledTimes(2);
      expect(mockedApi.listProxies).toHaveBeenCalled();
    });
    expect(within(usRow).getByLabelText("US East Residential")).not.toBeChecked();
    expect(within(deRow).getByLabelText("Frankfurt Static")).toBeChecked();
    const toasts = useUiStore.getState().toasts;
    expect(toasts.some((toast) => toast.tone === "danger")).toBe(true);
    expect(toasts.some((toast) => toast.tone === "success")).toBe(false);
  });
});

describe("parseProxyPaste", () => {
  it("parses URI, authority, colon-delimited, and bracketed IPv6 endpoints", () => {
    expect(parseProxyPaste("SOCKS5H://alice:secret@Proxy.Example.COM:1080/")).toEqual({
      protocol: "socks5",
      host: "proxy.example.com",
      port: 1080,
      username: "alice",
      password: "secret",
    });

    expect(
      parseProxyPaste("http://user:p%40ss%3A%2520+1@198.51.100.4:8080")
    ).toEqual({
      protocol: "http",
      host: "198.51.100.4",
      port: 8080,
      username: "user",
      password: "p@ss:%20+1",
    });

    expect(parseProxyPaste("user:p%40ss@198.51.100.4:8080", "socks5")).toEqual({
      host: "198.51.100.4",
      port: 8080,
      username: "user",
      password: "p@ss",
    });

    expect(
      parseProxyPaste("198.51.100.4:8080:user:pa:ss:word%literal")
    ).toEqual({
      host: "198.51.100.4",
      port: 8080,
      username: "user",
      password: "pa:ss:word%literal",
    });

    expect(parseProxyPaste("198.51.100.4:8080:user:p@ssword")).toEqual({
      host: "198.51.100.4",
      port: 8080,
      username: "user",
      password: "p@ssword",
    });

    // host:port:user:pass with BOTH '@' and ':digits' inside password must NOT be misread as user@host:port
    expect(parseProxyPaste("198.51.100.4:8080:user:p@ss:1234")).toEqual({
      host: "198.51.100.4",
      port: 8080,
      username: "user",
      password: "p@ss:1234",
    });

    expect(parseProxyPaste("proxy.example.com:8080:user:p@ss:1234")).toEqual({
      host: "proxy.example.com",
      port: 8080,
      username: "user",
      password: "p@ss:1234",
    });

    expect(parseProxyPaste("[::1]:8080:user:p@ss:1234")).toEqual({
      host: "::1",
      port: 8080,
      username: "user",
      password: "p@ss:1234",
    });

    // user:pass@host:port whose password starts with digits: must still parse as authority
    expect(parseProxyPaste("user:1234:pass@198.51.100.4:8080")).toEqual({
      host: "198.51.100.4",
      port: 8080,
      username: "user",
      password: "1234:pass",
    });

    expect(parseProxyPaste("[::1]:8080:u:p:extra")).toEqual({
      host: "::1",
      port: 8080,
      username: "u",
      password: "p:extra",
    });

    expect(parseProxyPaste("[2001:0DB8::1]:1080")).toEqual({
      host: "2001:db8::1",
      port: 1080,
    });

    expect(parseProxyPaste("  198.51.100.4:3128\r\n")).toEqual({
      host: "198.51.100.4",
      port: 3128,
    });

    // RFC 1929 SOCKS5 permits ':' inside username
    expect(parseProxyPaste("socks5://ok%3Auser:pass@198.51.100.4:1080")).toEqual({
      protocol: "socks5",
      host: "198.51.100.4",
      port: 1080,
      username: "ok:user",
      password: "pass",
    });
  });

  it("does not hijack bare hostnames or bare IPv6 and rejects invalid ports, schemes, paths, and HTTP Basic Auth ':' usernames", () => {
    // Plain hosts & bare IPv6 (including numeric second hextet)
    expect(parseProxyPaste("proxy.example.com")).toBeNull();
    expect(parseProxyPaste("198.51.100.4")).toBeNull();
    expect(parseProxyPaste("2001:db8::1")).toBeNull();
    expect(parseProxyPaste("::1")).toBeNull();
    expect(parseProxyPaste("fe80:8080:abcd:1234::1")).toBeNull();
    expect(parseProxyPaste("[2001:db8::1]")).toBeNull();

    // Invalid ports
    expect(parseProxyPaste("198.51.100.4:0")).toBeNull();
    expect(parseProxyPaste("198.51.100.4:65536")).toBeNull();
    expect(parseProxyPaste("198.51.100.4:99999")).toBeNull();
    expect(parseProxyPaste("198.51.100.4:abc")).toBeNull();
    expect(parseProxyPaste("http://u:p@198.51.100.4:0")).toBeNull();
    expect(parseProxyPaste("[::1]:70000:u:p")).toBeNull();
    expect(parseProxyPaste("198.51.100.4:99999:user:p@ss:1234")).toBeNull();

    // RFC 7617 §2 forbids ':' inside HTTP/HTTPS Basic Auth usernames
    expect(parseProxyPaste("http://bad%3Auser:pass@198.51.100.4:8080")).toBeNull();
    expect(parseProxyPaste("https://bad%3Auser:pass@198.51.100.4:8443")).toBeNull();
    expect(parseProxyPaste("bad%3Auser:pass@198.51.100.4:8080", "http")).toBeNull();
    expect(parseProxyPaste("bad%3Auser:pass@198.51.100.4:8080", "https")).toBeNull();

    // Unsupported schemes, authority hijacks, malformed percent-encoding, multi-line
    expect(parseProxyPaste("ftp://u:p@198.51.100.4:21")).toBeNull();
    expect(parseProxyPaste("http://198.51.100.4:8080/p@evil.com:9090")).toBeNull();
    expect(parseProxyPaste("http://198.51.100.4:8080\\p@evil.com:9090")).toBeNull();
    expect(parseProxyPaste("http://u:p%ZZ@198.51.100.4:8080")).toBeNull();
    expect(parseProxyPaste("198.51.100.4:8080\n198.51.100.5:8080")).toBeNull();
    expect(parseProxyPaste("999.999.999.999:8080")).toBeNull();
    expect(parseProxyPaste("01.02.03.04:8080")).toBeNull();
  });
});
