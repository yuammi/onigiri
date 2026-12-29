import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FolderInput,
  Plus,
  RefreshCw,
  Save,
  Trash2,
  X,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  ConfirmDialog,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  PathInput,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Tabs,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import {
  api,
  type AppBootstrap,
  type AppSettings,
  type BrandConfig,
  type ChromiumDialect,
  type EngineKind,
  type KernelRecord,
  type ProxyNode,
  type RemoteKernelRelease,
  type UpdateSettingsPatch,
} from "@/lib/api";
import { DEFAULT_BRAND } from "@/lib/brand";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import {
  formatBytes,
  formatDateTime,
  formatIsoDate,
  formatSpeed,
} from "@/lib/format";
import { groupRemoteKernelReleases } from "@/lib/kernelReleases";
import {
  openExternalUrl,
  pickOpenFile,
  writeClipboardText,
} from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface KernelsSettingsSectionProps {
  settings: AppSettings;
  brand?: BrandConfig;
}

function downloadProxyHost({ host, name, protocol }: ProxyNode) {
  const address = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return name.trim() ? address : `${protocol}://${address}`;
}

const DIRECT_PROXY_SENTINEL = "__direct__";
const CHROMIUM_DIALECTS: readonly ChromiumDialect[] = [
  "apostate",
  "fingerprint_chromium",
  "ovobrowser",
  "vanilla",
];

function kernelEngine(kernel: KernelRecord): EngineKind {
  return kernel.engine_kind === "chromium" ? "chromium" : "camoufox";
}

export function KernelsSettingsSection({
  settings,
  brand = DEFAULT_BRAND,
}: KernelsSettingsSectionProps) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();

  const activeEngineTab = useUiStore((s) => s.activeKernelEngineTab);
  const setActiveEngineTab = useUiStore((s) => s.setActiveKernelEngineTab);
  const kernelDownload = useUiStore((s) => s.kernelDownload);
  const setKernelDownload = useUiStore((s) => s.setKernelDownload);
  const pushToast = useUiStore((s) => s.pushToast);

  const defaultApostateRepo =
    brand.upstream_chromium_repo || DEFAULT_BRAND.upstream_chromium_repo || "heretic-tech/apostate";
  const altAliasmodeRepo =
    brand.upstream_chromium_alt_repo ||
    DEFAULT_BRAND.upstream_chromium_alt_repo ||
    "aliasmode/aliasmode-chromium";

  const [selectedChromiumRepo, setSelectedChromiumRepo] =
    React.useState<string>(defaultApostateRepo);
  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [expandedGroups, setExpandedGroups] = React.useState<Set<string>>(
    () => new Set()
  );

  const [mirrorUrlInput, setMirrorUrlInput] = React.useState(
    () => settings.kernel_mirror_url ?? ""
  );
  const [selectedProxyId, setSelectedProxyId] = React.useState(
    () => settings.kernel_download_proxy_id ?? DIRECT_PROXY_SENTINEL
  );

  const [remoteReleasesByEngine, setRemoteReleasesByEngine] = React.useState<
    Record<EngineKind, RemoteKernelRelease[] | null>
  >({
    camoufox: null,
    chromium: null,
  });
  const [remoteError, setRemoteError] = React.useState<string | null>(null);
  const [kernelError, setKernelError] = React.useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<KernelRecord | null>(
    null
  );

  const [offlineModalOpen, setOfflineModalOpen] = React.useState(false);
  const [offlineZipPath, setOfflineZipPath] = React.useState("");
  const [offlineDialect, setOfflineDialect] =
    React.useState<ChromiumDialect>("apostate");
  const [offlineError, setOfflineError] = React.useState<string | null>(null);

  // BYO Custom Local Chromium Binary Dialog
  const [byoModalOpen, setByoModalOpen] = React.useState(false);
  const [byoBinaryPath, setByoBinaryPath] = React.useState("");
  const [byoDialect, setByoDialect] =
    React.useState<ChromiumDialect>("apostate");
  const [byoLabel, setByoLabel] = React.useState("");
  const [byoError, setByoError] = React.useState<string | null>(null);

  const [cancelling, setCancelling] = React.useState(false);

  React.useEffect(() => {
    setMirrorUrlInput(settings.kernel_mirror_url ?? "");
  }, [settings.kernel_mirror_url]);

  React.useEffect(() => {
    setSelectedProxyId(
      settings.kernel_download_proxy_id ?? DIRECT_PROXY_SENTINEL
    );
  }, [settings.kernel_download_proxy_id]);

  React.useEffect(() => {
    setExpandedGroups(new Set());
  }, [activeEngineTab, selectedChromiumRepo]);

  const kernelsQuery = useQuery({
    queryKey: queryKeys.kernels,
    queryFn: () => api.listInstalledKernels(),
  });

  const proxiesQuery = useQuery({
    queryKey: queryKeys.proxies,
    queryFn: () => api.listProxies(),
  });

  const allInstalledKernels = kernelsQuery.data ?? [];
  const installedKernels = React.useMemo(
    () => allInstalledKernels.filter((k) => kernelEngine(k) === activeEngineTab),
    [allInstalledKernels, activeEngineTab]
  );
  const proxies = proxiesQuery.data ?? [];
  const selectedProxy = proxies.find((proxy) => proxy.id === selectedProxyId);
  const selectedProxyLabel = selectedProxy
    ? [selectedProxy.name.trim(), downloadProxyHost(selectedProxy)].filter(Boolean).join(" · ")
    : "";

  const isChromiumTab = activeEngineTab === "chromium";
  const effectiveMirrorUrl = mirrorUrlInput.trim() || null;
  const effectiveProxyId =
    selectedProxyId === DIRECT_PROXY_SENTINEL ? null : selectedProxyId;

  const isDownloading =
    kernelDownload !== null &&
    (kernelDownload.phase === "downloading" ||
      kernelDownload.phase === "verifying" ||
      kernelDownload.phase === "extracting");

  const setActiveMutation = useMutation({
    mutationFn: ({
      version,
      engine,
    }: {
      version: string;
      engine: EngineKind;
    }) =>
      engine === "chromium"
        ? api.setActiveKernel(version, "chromium")
        : api.setActiveKernel(version),
    onSuccess: (res, vars) => {
      setKernelError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      pushToast({
        message:
          vars.engine === "chromium"
            ? t("settings.kernels.chromiumActiveToast", {
                version: res.new_version,
              })
            : t("settings.kernels.uaSyncedToast", {
                version: res.new_version,
                count: res.affected_profiles,
              }),
        // Match App.tsx CFM_EVENTS.KERNEL_UA_SYNCED tone so uiStore deduplicates
        // live event + mutation callback while standalone SettingsView still toasts.
        tone: "default",
      });
    },
    onError: (err) => {
      const msg = formatAppError(t, err);
      setKernelError(msg);
      pushToast({ message: msg, tone: "danger" });
    },
  });

  const deleteKernelMutation = useMutation({
    mutationFn: (version: string) => api.deleteKernel(version),
    onSuccess: (_data, version) => {
      setKernelError(null);
      setDeleteTarget(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message: t("settings.kernels.deletedToast", { version }),
        tone: "success",
      });
    },
    onError: (err) => {
      const msg = formatAppError(t, err);
      setDeleteTarget(null);
      setKernelError(msg);
      pushToast({ message: msg, tone: "danger" });
    },
  });

  const saveConfigMutation = useMutation({
    mutationFn: () => {
      const patch: UpdateSettingsPatch = {};
      const trimmedMirror = mirrorUrlInput.trim();
      if (trimmedMirror.length > 0) {
        patch.kernel_mirror_url = trimmedMirror;
      } else if (settings.kernel_mirror_url !== null) {
        patch.kernel_mirror_url = null;
      }

      const nextProxyId =
        selectedProxyId === DIRECT_PROXY_SENTINEL ? null : selectedProxyId;
      if (nextProxyId !== null) {
        patch.kernel_download_proxy_id = nextProxyId;
      } else if (settings.kernel_download_proxy_id !== null) {
        patch.kernel_download_proxy_id = null;
      }

      return api.updateSettings(patch);
    },
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.settings, updated);
      queryClient.setQueryData<AppBootstrap | undefined>(
        queryKeys.bootstrap,
        (prev) => (prev ? { ...prev, settings: updated } : prev)
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message: t("settings.kernels.configSavedToast"),
        tone: "success",
      });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const fetchReleasesMutation = useMutation({
    mutationFn: (engine: EngineKind) =>
      engine === "chromium"
        ? api.fetchRemoteKernels(
            effectiveMirrorUrl,
            effectiveProxyId,
            "chromium",
            selectedChromiumRepo
          )
        : api.fetchRemoteKernels(effectiveMirrorUrl, effectiveProxyId),
    onSuccess: (releases, engine) => {
      setRemoteError(null);
      setRemoteReleasesByEngine((prev) => ({ ...prev, [engine]: releases }));
    },
    onError: (err) => {
      const msg = formatAppError(t, err);
      setRemoteError(msg);
      pushToast({ message: msg, tone: "danger" });
    },
  });

  const downloadKernelMutation = useMutation({
    mutationFn: ({
      release,
      engine,
    }: {
      release: RemoteKernelRelease;
      engine: EngineKind;
    }) => {
      setKernelDownload(
        {
          version: release.version,
          phase: "downloading",
          downloaded_bytes: 0,
          total_bytes: release.size_bytes || null,
          speed_bps: 0,
          error: null,
        },
        engine
      );
      return engine === "chromium"
        ? api.downloadKernel(
            release.version,
            effectiveMirrorUrl,
            effectiveProxyId,
            "chromium",
            release.source_repo ?? selectedChromiumRepo
          )
        : api.downloadKernel(
            release.version,
            effectiveMirrorUrl,
            effectiveProxyId
          );
    },
    onSuccess: (installed, vars) => {
      if (
        useUiStore.getState().kernelDownload?.version === vars.release.version
      ) {
        setKernelDownload(null);
      }
      setKernelError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message:
          vars.engine === "chromium"
            ? t("settings.kernels.chromiumDownloadedToast", {
                version: installed.version,
              })
            : t("settings.kernels.downloadedToast", {
                version: installed.version,
              }),
        tone: "success",
      });
    },
    onError: (err, vars) => {
      if (
        useUiStore.getState().kernelDownload?.version === vars.release.version
      ) {
        setKernelDownload(null);
      }
      const msg = formatAppError(t, err);
      setRemoteError(msg);
      pushToast({ message: msg, tone: "danger" });
    },
  });

  const importOfflineMutation = useMutation({
    mutationFn: ({
      archivePath,
      engine,
      dialect,
    }: {
      archivePath: string;
      engine: EngineKind;
      dialect: ChromiumDialect;
    }) =>
      engine === "chromium"
        ? api.importOfflineKernel(archivePath, null, "chromium", dialect)
        : api.importOfflineKernel(archivePath, null),
    onSuccess: (installed) => {
      setOfflineError(null);
      setOfflineModalOpen(false);
      setOfflineZipPath("");
      setKernelError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message: t("settings.kernels.importedToast", {
          version: installed.version,
        }),
        tone: "success",
      });
    },
    onError: (err) => {
      const msg = formatAppError(t, err);
      setOfflineError(msg);
      pushToast({ message: msg, tone: "danger" });
    },
  });

  const registerByoMutation = useMutation({
    mutationFn: () =>
      api.registerCustomKernel(
        byoBinaryPath.trim(),
        byoDialect,
        byoLabel.trim() || null
      ),
    onSuccess: (registered) => {
      setByoError(null);
      setByoModalOpen(false);
      setByoBinaryPath("");
      setByoLabel("");
      setKernelError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message: t("settings.kernels.byoRegisteredToast", {
          version: registered.version,
        }),
        tone: "success",
      });
    },
    onError: (err) => {
      const msg = formatAppError(t, err);
      setByoError(msg);
      pushToast({ message: msg, tone: "danger" });
    },
  });

  const offlineFilters = isChromiumTab
    ? [{ name: "Chromium Kernel Archive", extensions: ["zip", "zst"] }]
    : [{ name: "Camoucat Kernel Archive", extensions: ["zip"] }];

  const handleImportOfflineClick = async () => {
    const picked = await pickOpenFile({
      title: isChromiumTab
        ? t("settings.kernels.chromiumImportOffline")
        : t("settings.kernels.importOffline"),
      filters: offlineFilters,
    });
    if (picked) {
      importOfflineMutation.mutate({
        archivePath: picked,
        engine: activeEngineTab,
        dialect: offlineDialect,
      });
      return;
    }
    setOfflineError(null);
    setOfflineModalOpen(true);
  };

  const handleBrowseOfflineInModal = async () => {
    const picked = await pickOpenFile({
      title: isChromiumTab
        ? t("settings.kernels.chromiumImportOffline")
        : t("settings.kernels.importOffline"),
      filters: offlineFilters,
    });
    if (picked) {
      setOfflineZipPath(picked);
      setOfflineError(null);
    }
  };

  const handleBrowseByoBinary = async () => {
    const picked = await pickOpenFile({
      title: t("settings.kernels.byoDialogTitle"),
    });
    if (picked) {
      setByoBinaryPath(picked);
      setByoError(null);
    }
  };

  const handleCancelDownload = async () => {
    if (!kernelDownload || cancelling) {
      return;
    }
    setCancelling(true);
    try {
      await api.cancelKernelDownload(kernelDownload.version);
      setKernelDownload(null);
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      setCancelling(false);
    }
  };

  const installedVersionSet = React.useMemo(
    () => new Set(installedKernels.map((k) => k.version)),
    [installedKernels]
  );

  // Backwards compatibility: match legacy un-tagged installs (e.g. `apostate-155.0.8059.31`)
  // strictly by exact archive SHA-256 so sibling patch releases are never mis-marked.
  const installedShaSet = React.useMemo(
    () =>
      new Set(
        installedKernels
          .map((k) => k.sha256.trim().toLowerCase())
          .filter((sha) => sha.length > 0)
      ),
    [installedKernels]
  );

  const handleCopySha256 = async (hash: string) => {
    const ok = await writeClipboardText(hash);
    if (ok) {
      pushToast({ message: t("common.copied"), tone: "success" });
    } else {
      pushToast({ message: t("common.clipboardFailed"), tone: "danger" });
    }
  };

  const handleToggleGroup = (groupKey: string) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(groupKey)) {
        next.delete(groupKey);
      } else {
        next.add(groupKey);
      }
      return next;
    });
  };

  const remoteReleases = remoteReleasesByEngine[activeEngineTab];
  const groupedRemoteReleases = React.useMemo(
    () =>
      remoteReleases
        ? groupRemoteKernelReleases(remoteReleases, activeEngineTab)
        : [],
    [remoteReleases, activeEngineTab]
  );

  const downloadPercent =
    kernelDownload &&
    kernelDownload.total_bytes &&
    kernelDownload.total_bytes > 0
      ? Math.min(
          100,
          Math.round(
            (kernelDownload.downloaded_bytes / kernelDownload.total_bytes) * 100
          )
        )
      : null;

  const activeUpstreamRepo = isChromiumTab
    ? selectedChromiumRepo
    : brand.upstream_kernel_repo || DEFAULT_BRAND.upstream_kernel_repo;
  const activeLicenseBadge = isChromiumTab
    ? t("settings.kernels.chromiumLicenseBadge")
    : t("settings.kernels.camoufoxLicenseBadge");
  const isAliasmodeSelected =
    isChromiumTab && selectedChromiumRepo === altAliasmodeRepo;
  const hasCustomMirror = Boolean(settings.kernel_mirror_url?.trim());
  const hasCustomProxy = Boolean(settings.kernel_download_proxy_id);

  const renderRemoteReleaseRow = (
    release: RemoteKernelRelease,
    options: {
      isLatest?: boolean;
      isOlderPatch?: boolean;
      groupKey?: string;
      olderCount?: number;
      isExpanded?: boolean;
    } = {}
  ) => {
    const {
      isLatest = false,
      isOlderPatch = false,
      groupKey,
      olderCount = 0,
      isExpanded = false,
    } = options;
    const trimmedSha = release.sha256?.trim() ?? "";
    const normalizedSha = trimmedSha.toLowerCase();
    const alreadyInstalled =
      installedVersionSet.has(release.version) ||
      (normalizedSha.length > 0 && installedShaSet.has(normalizedSha));
    const isThisDownloading =
      isDownloading && kernelDownload?.version === release.version;
    const publishedDate = formatIsoDate(release.published_at);
    const publishedTooltip = release.published_at
      ? formatDateTime(release.published_at, i18n.language)
      : undefined;
    const rowKey = `${release.version}::${release.tag_name}::${release.asset_name}`;
    const majorText = isChromiumTab
      ? `Cr ${release.chromium_version ?? release.firefox_major}`
      : `FF ${release.firefox_major}`;
    const rowLoading =
      isThisDownloading ||
      (downloadKernelMutation.isPending &&
        downloadKernelMutation.variables?.release.version === release.version &&
        downloadKernelMutation.variables?.release.tag_name ===
          release.tag_name);

    return (
      <tr
        key={rowKey}
        className={cn(
          "transition-colors hover:bg-bg-surface-hover/60",
          isOlderPatch && "bg-bg-surface-subtle/35"
        )}
      >
        <td
          className={cn(
            "overflow-hidden py-2 pr-3 align-middle",
            isOlderPatch ? "pl-7" : "pl-3"
          )}
        >
          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
            <span
              title={release.version}
              className={cn(
                "min-w-0 max-w-full truncate text-[12px] font-medium",
                "tabular-nums text-text-primary"
              )}
            >
              {release.version}
            </span>
            {isLatest && (
              <Badge
                variant="ok"
                data-testid="kernel-latest-badge"
                className="shrink-0 text-[10px]"
              >
                {t("settings.kernels.latestBadge")}
              </Badge>
            )}
            {isChromiumTab &&
              release.tag_name &&
              release.tag_name !== release.version && (
                <Badge
                  variant="neutral"
                  className="shrink-0 font-mono text-[10px]"
                >
                  {release.tag_name}
                </Badge>
              )}
            <span
              className={cn(
                "shrink-0 whitespace-nowrap text-[11px]",
                "tabular-nums text-text-muted"
              )}
            >
              {majorText}
            </span>
            {release.prerelease && isChromiumTab && (
              <Badge variant="warn" className="shrink-0 text-[10px]">
                {t("settings.kernels.prereleaseBadge")}
              </Badge>
            )}
            {release.published_at && (
              <span
                title={publishedTooltip}
                className={cn(
                  "shrink-0 whitespace-nowrap text-[11px]",
                  "tabular-nums text-text-muted md:hidden"
                )}
              >
                {publishedDate}
              </span>
            )}
            {trimmedSha.length > 0 && (
              <button
                type="button"
                data-testid={`kernel-copy-sha-${release.version}`}
                aria-label={t("settings.kernels.copySha256")}
                title={t("settings.kernels.sha256Tooltip", {
                  hash: trimmedSha,
                })}
                onClick={() => {
                  void handleCopySha256(trimmedSha);
                }}
                className={cn(
                  "inline-flex shrink-0 items-center gap-1 rounded-[var(--radius-sm)]",
                  "border border-border-hairline bg-bg-surface-subtle/60 px-1.5 py-0.5",
                  "font-mono text-[10px] tabular-nums text-text-muted",
                  "transition-colors hover:bg-bg-surface-hover hover:text-text-primary"
                )}
              >
                <span>{trimmedSha.slice(0, 8)}</span>
                <Copy className="h-2.5 w-2.5 shrink-0" />
              </button>
            )}
          </div>
          {!isOlderPatch && olderCount > 0 && groupKey && (
            <div className="mt-1">
              <button
                type="button"
                data-testid={`kernel-group-toggle-${groupKey}`}
                aria-expanded={isExpanded}
                onClick={() => handleToggleGroup(groupKey)}
                className={cn(
                  "inline-flex items-center gap-1 rounded-[var(--radius-sm)]",
                  "px-1 py-0.5 text-[11px] font-medium text-text-secondary",
                  "transition-colors hover:bg-bg-surface-hover hover:text-text-primary"
                )}
              >
                {isExpanded ? (
                  <ChevronDown className="h-3 w-3 shrink-0" />
                ) : (
                  <ChevronRight className="h-3 w-3 shrink-0" />
                )}
                <span>
                  {isExpanded
                    ? t("settings.kernels.hideOlderPatches", {
                        count: olderCount,
                      })
                    : t("settings.kernels.showOlderPatches", {
                        count: olderCount,
                      })}
                </span>
              </button>
            </div>
          )}
        </td>
        <td
          className={cn(
            "hidden whitespace-nowrap px-3 py-2 align-middle",
            "text-[11.5px] tabular-nums text-text-secondary md:table-cell"
          )}
        >
          <span title={publishedTooltip}>{publishedDate}</span>
        </td>
        <td
          className={cn(
            "whitespace-nowrap px-3 py-2 align-middle",
            "text-[12px] tabular-nums text-text-secondary"
          )}
        >
          {formatBytes(release.size_bytes)}
        </td>
        <td className="overflow-hidden px-3 py-2 text-right align-middle">
          <Button
            variant={alreadyInstalled ? "secondary" : "primary"}
            size="xs"
            className="shrink-0 whitespace-nowrap"
            data-testid={`kernel-download-${release.version}`}
            disabled={isDownloading}
            loading={rowLoading}
            onClick={() =>
              downloadKernelMutation.mutate({
                release,
                engine: activeEngineTab,
              })
            }
          >
            <Download className="h-3 w-3" />
            {isThisDownloading
              ? t("settings.kernels.downloading")
              : t("settings.kernels.download")}
          </Button>
        </td>
      </tr>
    );
  };

  const camoufoxCount = allInstalledKernels.filter(
    (k) => kernelEngine(k) === "camoufox"
  ).length;
  const chromiumCount = allInstalledKernels.filter(
    (k) => kernelEngine(k) === "chromium"
  ).length;

  return (
    <div className="min-w-0">
      {/* Dual-Engine Tabs Header (Camoufox MPL-2.0 vs Chromium GPL-3.0) */}
      <div className="space-y-3 px-4 py-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Tabs
            value={activeEngineTab}
            onValueChange={(val) => {
              setActiveEngineTab(val as EngineKind);
              setRemoteError(null);
              setKernelError(null);
            }}
          >
            <TabsList>
              <TabsTrigger
                value="camoufox"
                data-testid="kernels-tab-camoufox"
                className="gap-1.5"
              >
                <span>{t("settings.kernels.tabs.camoufox")}</span>
                <Badge variant="neutral" className="px-1.5 text-[10px]">
                  {t("settings.kernels.camoufoxLicenseBadge")}
                </Badge>
                {camoufoxCount > 0 && (
                  <span className="font-mono text-[10.5px] tabular-nums text-text-muted">
                    {camoufoxCount}
                  </span>
                )}
              </TabsTrigger>
              <TabsTrigger
                value="chromium"
                data-testid="kernels-tab-chromium"
                className="gap-1.5"
              >
                <span>{t("settings.kernels.tabs.chromium")}</span>
                <Badge variant="neutral" className="px-1.5 text-[10px]">
                  {t("settings.kernels.chromiumLicenseBadge")}
                </Badge>
                {chromiumCount > 0 && (
                  <span className="font-mono text-[10.5px] tabular-nums text-text-muted">
                    {chromiumCount}
                  </span>
                )}
              </TabsTrigger>
            </TabsList>
          </Tabs>

          <Button
            variant="ghost"
            size="xs"
            data-testid="kernels-open-upstream-repo"
            onClick={() =>
              void openExternalUrl(`https://github.com/${activeUpstreamRepo}`)
            }
          >
            <ExternalLink className="h-3 w-3" />
            <span className="font-mono text-[11px]">{activeUpstreamRepo}</span>
          </Button>
        </div>
      </div>

      {/* Installed Kernels */}
      <div className="min-w-0 space-y-3 px-4 py-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[13px] font-semibold text-text-primary">
            {t("settings.kernels.installedTitle")}
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            {isChromiumTab && (
              <Button
                variant="secondary"
                size="sm"
                data-testid="settings-register-byo-kernel"
                onClick={() => {
                  setByoError(null);
                  setByoModalOpen(true);
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                {t("settings.kernels.registerByo")}
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              data-testid="settings-import-offline-kernel"
              loading={importOfflineMutation.isPending && !offlineModalOpen}
              onClick={() => {
                void handleImportOfflineClick();
              }}
            >
              <FolderInput className="h-3.5 w-3.5" />
              {isChromiumTab
                ? t("settings.kernels.chromiumImportOffline")
                : t("settings.kernels.importOffline")}
            </Button>
          </div>
        </div>

        {kernelError && (
          <div
            role="alert"
            data-testid="settings-kernel-error"
            className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
          >
            {kernelError}
          </div>
        )}

        <div className="table-container min-w-0 overflow-x-auto rounded-[var(--radius-md)]">
          <table className="w-full table-fixed border-collapse text-left">
            <thead>
              <tr className="bg-bg-surface-subtle text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                <th scope="col" className="overflow-hidden text-ellipsis whitespace-nowrap px-3 py-2">
                  {t("settings.kernels.columns.version")}
                </th>
                <th scope="col" className="hidden overflow-hidden text-ellipsis whitespace-nowrap px-3 py-2 sm:table-cell sm:w-[76px] md:w-[88px]">
                  {isChromiumTab
                    ? t("settings.kernels.columns.chromium")
                    : t("settings.kernels.columns.firefox")}
                </th>
                <th scope="col" className="hidden overflow-hidden text-ellipsis whitespace-nowrap px-3 py-2 md:table-cell md:w-[92px] lg:w-[104px]">
                  {t("settings.kernels.columns.source")}
                </th>
                <th scope="col" className="w-[104px] overflow-hidden text-ellipsis whitespace-nowrap px-3 py-2 sm:w-[120px] md:w-[132px]">
                  {t("settings.kernels.columns.status")}
                </th>
                <th
                  scope="col"
                  className={cn(
                    "w-[152px] overflow-hidden text-ellipsis whitespace-nowrap",
                    "px-3 py-2 text-right sm:w-[164px] md:w-[212px]"
                  )}
                >
                  {t("settings.kernels.columns.actions")}
                </th>
              </tr>
            </thead>
            <tbody className="bg-bg-canvas">
              {installedKernels.length === 0 ? (
                <tr>
                  <td
                    colSpan={5}
                    className="px-3 py-4 text-center text-[12px] text-text-muted [overflow-wrap:anywhere]"
                  >
                    {kernelsQuery.isLoading
                      ? t("common.loading")
                      : t("settings.kernels.installedEmpty")}
                  </td>
                </tr>
              ) : (
                installedKernels.map((kernel) => {
                  const isByo = Boolean(kernel.binary_path_override);
                  const sourceLabel = isByo
                    ? t("settings.kernels.sourceByo")
                    : kernel.source === "offline"
                      ? t("settings.kernels.sourceOffline")
                      : t("settings.kernels.sourceGithub");
                  const installedAtText = formatDateTime(
                    kernel.installed_at,
                    i18n.language
                  );
                  const majorLabel = isChromiumTab
                    ? `Cr ${kernel.firefox_major}`
                    : `FF ${kernel.firefox_major}`;
                  return (
                    <tr
                      key={kernel.version}
                      data-testid={`installed-kernel-row-${kernel.version}`}
                      className="transition-colors hover:bg-bg-surface-hover/60"
                    >
                      <td className="overflow-hidden px-3 py-2.5 align-middle">
                        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                          <span
                            title={
                              kernel.binary_path_override
                                ? `${kernel.version} (${kernel.binary_path_override})`
                                : kernel.version
                            }
                            className="min-w-0 max-w-full truncate text-[12px] font-medium tabular-nums text-text-primary"
                          >
                            {kernel.version}
                          </span>
                          <span className="shrink-0 whitespace-nowrap text-[11px] tabular-nums text-text-muted sm:hidden">
                            {majorLabel}
                          </span>
                          {isByo && (
                            <Badge
                              variant="accent"
                              data-testid={`kernel-byo-badge-${kernel.version}`}
                              className="shrink-0"
                            >
                              {t("settings.kernels.byoBadge")}
                            </Badge>
                          )}
                          {kernel.dialect && (
                            <Badge variant="neutral" className="shrink-0 font-mono text-[10px]">
                              {kernel.dialect}
                            </Badge>
                          )}
                          {!isChromiumTab && kernel.ubo_rel_path && (
                            <Badge variant="neutral" className="shrink-0">
                              {t("settings.kernels.uboBundled")}
                            </Badge>
                          )}
                        </div>
                      </td>
                      <td className="hidden whitespace-nowrap px-3 py-2.5 align-middle text-[12px] tabular-nums text-text-secondary sm:table-cell">
                        {majorLabel}
                      </td>
                      <td className="hidden overflow-hidden px-3 py-2.5 align-middle text-[12px] text-text-secondary md:table-cell">
                        <span title={sourceLabel} className="block truncate">
                          {sourceLabel}
                        </span>
                      </td>
                      <td className="overflow-hidden px-3 py-2.5 align-middle">
                        {kernel.is_active ? (
                          <Badge variant="ok" className="max-w-full shrink-0">
                            <Check className="h-3 w-3 shrink-0" />
                            <span className="truncate">
                              {t("settings.kernels.activeBadge")}
                            </span>
                          </Badge>
                        ) : (
                          <span
                            title={installedAtText}
                            className="block truncate text-[11px] tabular-nums text-text-muted"
                          >
                            {installedAtText}
                          </span>
                        )}
                      </td>
                      <td className="overflow-hidden px-3 py-2.5 align-middle">
                        <div className="flex max-w-full items-center justify-end gap-1.5">
                          {!kernel.is_active && (
                            <Button
                              variant="secondary"
                              size="xs"
                              className="shrink-0 whitespace-nowrap"
                              data-testid={`kernel-set-active-${kernel.version}`}
                              loading={
                                setActiveMutation.isPending &&
                                setActiveMutation.variables?.version ===
                                  kernel.version
                              }
                              onClick={() =>
                                setActiveMutation.mutate({
                                  version: kernel.version,
                                  engine: activeEngineTab,
                                })
                              }
                            >
                              {t("settings.kernels.setActive")}
                            </Button>
                          )}
                          <Button
                            variant="danger-outline"
                            size="xs"
                            title={t("common.delete")}
                            className="shrink-0 whitespace-nowrap"
                            data-testid={`kernel-delete-${kernel.version}`}
                            onClick={() => setDeleteTarget(kernel)}
                          >
                            <Trash2 className="h-3 w-3 shrink-0" />
                            <span className="sr-only md:not-sr-only">
                              {t("common.delete")}
                            </span>
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Kernel Download Progress Strip */}
      {isDownloading && kernelDownload && (
        <div
          data-testid="settings-kernel-download-progress"
          className="space-y-2 bg-bg-surface-subtle px-4 py-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Download className="h-3.5 w-3.5 shrink-0 text-accent" />
              <span className="text-[12px] font-medium tabular-nums text-text-primary">
                {kernelDownload.version}
              </span>
              <Badge variant="accent">
                {t(`settings.kernels.phase.${kernelDownload.phase}`)}
              </Badge>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-[11px] tabular-nums text-text-secondary">
                {formatBytes(kernelDownload.downloaded_bytes)}
                {kernelDownload.total_bytes
                  ? ` / ${formatBytes(kernelDownload.total_bytes)}`
                  : ""}
                {downloadPercent !== null ? ` (${downloadPercent}%)` : ""}
                {kernelDownload.speed_bps > 0
                  ? ` · ${formatSpeed(kernelDownload.speed_bps)}`
                  : ""}
              </span>
              <Button
                variant="secondary"
                size="xs"
                data-testid="settings-cancel-kernel-download"
                loading={cancelling}
                onClick={() => {
                  void handleCancelDownload();
                }}
              >
                <X className="h-3 w-3" />
                {t("settings.kernels.cancel")}
              </Button>
            </div>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-border-hairline">
            <div
              className="h-full bg-accent transition-[width] duration-150"
              style={{
                width: downloadPercent !== null ? `${downloadPercent}%` : "35%",
              }}
            />
          </div>
        </div>
      )}

      {/* Remote Releases */}
      <div className="min-w-0 space-y-3 px-4 py-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[13px] font-semibold text-text-primary">
            {t("settings.kernels.remoteTitle")}
          </h3>
          <Button
            variant="secondary"
            size="sm"
            data-testid="settings-fetch-releases"
            loading={fetchReleasesMutation.isPending}
            onClick={() => fetchReleasesMutation.mutate(activeEngineTab)}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {fetchReleasesMutation.isPending
              ? t("settings.kernels.fetchingReleases")
              : t("settings.kernels.fetchReleases")}
          </Button>
        </div>

        {remoteError && (
          <div
            role="alert"
            className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
          >
            {remoteError}
          </div>
        )}

        {remoteReleases === null || remoteReleases.length === 0 ? (
          <p className="text-[12px] text-text-muted">
            {isChromiumTab
              ? t("settings.kernels.chromiumRemoteEmpty")
              : t("settings.kernels.remoteEmpty")}
          </p>
        ) : (
          <div className="table-container min-w-0 overflow-x-auto rounded-[var(--radius-md)]">
            <table className="w-full table-fixed border-collapse text-left">
              <thead>
                <tr
                  className={cn(
                    "bg-bg-surface-subtle",
                    "text-[11px] font-semibold uppercase tracking-wider text-text-muted"
                  )}
                >
                  <th
                    scope="col"
                    className="overflow-hidden text-ellipsis whitespace-nowrap px-3 py-2"
                  >
                    {t("settings.kernels.columns.version")}
                  </th>
                  <th
                    scope="col"
                    className={cn(
                      "hidden overflow-hidden text-ellipsis whitespace-nowrap",
                      "px-3 py-2 md:table-cell md:w-[98px]"
                    )}
                  >
                    {t("settings.kernels.columns.published")}
                  </th>
                  <th
                    scope="col"
                    className={cn(
                      "w-[78px] overflow-hidden text-ellipsis whitespace-nowrap",
                      "px-3 py-2 sm:w-[88px]"
                    )}
                  >
                    {t("settings.backups.columns.size")}
                  </th>
                  <th
                    scope="col"
                    className={cn(
                      "w-[128px] overflow-hidden text-ellipsis whitespace-nowrap",
                      "px-3 py-2 text-right sm:w-[144px]"
                    )}
                  >
                    {t("settings.kernels.columns.actions")}
                  </th>
                </tr>
              </thead>
              <tbody className="bg-bg-canvas">
                {groupedRemoteReleases.map((group) => {
                  const hasActiveOlderDownload =
                    isDownloading &&
                    kernelDownload !== null &&
                    group.olderPatches.some(
                      (patch) => patch.version === kernelDownload.version
                    );
                  const isExpanded =
                    expandedGroups.has(group.groupKey) ||
                    hasActiveOlderDownload;
                  return (
                    <React.Fragment key={group.groupKey}>
                      {renderRemoteReleaseRow(group.primary, {
                        isLatest: group.isLatest,
                        groupKey: group.groupKey,
                        olderCount: group.olderPatches.length,
                        isExpanded,
                      })}
                      {isExpanded &&
                        group.olderPatches.map((older) =>
                          renderRemoteReleaseRow(older, {
                            isOlderPatch: true,
                          })
                        )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Advanced Download Options (Collapsed by default) */}
      <div className="min-w-0 px-4 py-3">
        <button
          type="button"
          data-testid="settings-kernel-advanced-toggle"
          aria-expanded={advancedOpen}
          onClick={() => setAdvancedOpen((prev) => !prev)}
          className={cn(
            "flex w-full flex-wrap items-center justify-between gap-2",
            "rounded-[var(--radius-md)] px-1 py-1 text-left transition-colors",
            "hover:bg-bg-surface-hover/60"
          )}
        >
          <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-text-primary">
            {advancedOpen ? (
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-text-muted" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5 shrink-0 text-text-muted" />
            )}
            <span>{t("settings.kernels.advancedOptions")}</span>
          </span>
          <span className="flex min-w-0 flex-wrap items-center gap-1.5">
            <span className="max-w-full truncate font-mono text-[11px] text-text-secondary">
              {activeUpstreamRepo}
            </span>
            <Badge
              variant={isChromiumTab ? "ok" : "neutral"}
              className="shrink-0 text-[10px]"
            >
              {activeLicenseBadge}
            </Badge>
            {isAliasmodeSelected && (
              <Badge variant="warn" className="shrink-0 text-[10px]">
                {t("settings.kernels.prereleaseBadge")}
              </Badge>
            )}
            {hasCustomMirror && (
              <Badge variant="accent" className="shrink-0 text-[10px]">
                {t("settings.kernels.advancedMirrorChip")}
              </Badge>
            )}
            {hasCustomProxy && (
              <Badge variant="accent" className="shrink-0 text-[10px]">
                {t("settings.kernels.advancedProxyChip")}
              </Badge>
            )}
          </span>
        </button>

        {advancedOpen && (
          <div className="mt-3 space-y-3">
            {/* Chromium GPL-3.0 External-Process Notice & Upstream Repo Selector */}
            {isChromiumTab && (
              <div
                data-testid="kernels-chromium-upstream-panel"
                className={cn(
                  "space-y-3 rounded-[var(--radius-lg)]",
                  "bg-[var(--tint-subtle)] p-3.5"
                )}
              >
                <p className="text-[11.5px] leading-[1.6] text-text-secondary">
                  {t("settings.kernels.chromiumUpstreamNotice")}
                </p>

                <div className="space-y-1.5">
                  <span className="block text-[11.5px] font-medium text-text-primary">
                    {t("settings.kernels.chromiumSourceLabel")}
                  </span>
                  <div
                    role="radiogroup"
                    aria-label={t("settings.kernels.chromiumSourceLabel")}
                    className="grid grid-cols-1 gap-2 sm:grid-cols-2"
                  >
                    <button
                      type="button"
                      role="radio"
                      aria-checked={
                        selectedChromiumRepo === defaultApostateRepo
                      }
                      data-testid="chromium-source-apostate"
                      onClick={() => {
                        setSelectedChromiumRepo(defaultApostateRepo);
                        setRemoteReleasesByEngine((prev) => ({
                          ...prev,
                          chromium: null,
                        }));
                        setRemoteError(null);
                      }}
                      className={cn(
                        "rounded-[var(--radius-md)] border p-2.5 text-left transition-colors",
                        selectedChromiumRepo === defaultApostateRepo
                          ? "border-accent bg-accent-subtle/60"
                          : "border-border-hairline bg-bg-canvas hover:bg-bg-surface-hover"
                      )}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="truncate font-mono text-[11.5px] font-semibold text-text-primary">
                          {defaultApostateRepo}
                        </span>
                        <Badge variant="ok" className="shrink-0 text-[10px]">
                          GPL-3.0
                        </Badge>
                      </div>
                      <p className="mt-1 text-[11px] leading-[1.6] text-text-secondary">
                        {t("settings.kernels.sourceApostateDesc")}
                      </p>
                    </button>

                    <button
                      type="button"
                      role="radio"
                      aria-checked={selectedChromiumRepo === altAliasmodeRepo}
                      data-testid="chromium-source-aliasmode"
                      onClick={() => {
                        setSelectedChromiumRepo(altAliasmodeRepo);
                        setRemoteReleasesByEngine((prev) => ({
                          ...prev,
                          chromium: null,
                        }));
                        setRemoteError(null);
                      }}
                      className={cn(
                        "rounded-[var(--radius-md)] border p-2.5 text-left transition-colors",
                        selectedChromiumRepo === altAliasmodeRepo
                          ? "border-accent bg-accent-subtle/60"
                          : "border-border-hairline bg-bg-canvas hover:bg-bg-surface-hover"
                      )}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="truncate font-mono text-[11.5px] font-semibold text-text-primary">
                          {altAliasmodeRepo}
                        </span>
                        <Badge variant="warn" className="shrink-0 text-[10px]">
                          {t("settings.kernels.prereleaseBadge")}
                        </Badge>
                      </div>
                      <p className="mt-1 text-[11px] leading-[1.6] text-text-secondary">
                        {t("settings.kernels.sourceAliasmodeDesc")}
                      </p>
                    </button>
                  </div>
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="settings-kernel-mirror-url"
                  className="mb-1 block text-[12px] font-medium text-text-primary"
                >
                  {t("settings.kernels.mirrorUrl")}
                </label>
                <Input
                  id="settings-kernel-mirror-url"
                  data-testid="settings-kernel-mirror-input"
                  mono
                  value={mirrorUrlInput}
                  onChange={(e) => setMirrorUrlInput(e.target.value)}
                  placeholder={t("settings.kernels.mirrorUrlPlaceholder")}
                />
              </div>
              <div>
                <label
                  htmlFor="settings-kernel-proxy-trigger"
                  className="mb-1 block text-[12px] font-medium text-text-primary"
                >
                  {t("settings.kernels.downloadProxy")}
                </label>
                <Select
                  value={selectedProxyId}
                  onValueChange={setSelectedProxyId}
                >
                  <SelectTrigger
                    id="settings-kernel-proxy-trigger"
                    data-testid="settings-kernel-proxy-select"
                    aria-label={t("settings.kernels.downloadProxy")}
                    title={selectedProxy ? `${selectedProxyLabel}:${selectedProxy.port}` : undefined}
                  >
                    <SelectValue>
                      {selectedProxy ? (
                        <span className="flex min-w-0">
                          <span className="truncate">{selectedProxyLabel}</span>
                          <span className="shrink-0 tabular-nums">:{selectedProxy.port}</span>
                        </span>
                      ) : undefined}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={DIRECT_PROXY_SENTINEL}>
                      {t("settings.kernels.systemDirect")}
                    </SelectItem>
                    {proxies.map((proxy) => (
                      <SelectItem
                        key={proxy.id}
                        value={proxy.id}
                        className="whitespace-normal [overflow-wrap:anywhere]"
                      >
                        {proxy.name.trim() && (
                          <span className="block font-medium">{proxy.name}</span>
                        )}
                        <span
                          dir="ltr"
                          className={cn(
                            "block break-all tabular-nums",
                            proxy.name.trim() && "mt-0.5 text-[11.5px] text-text-secondary"
                          )}
                        >
                          {downloadProxyHost(proxy)}
                          <span className="inline-block">:{proxy.port}</span>
                        </span>
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="flex justify-end">
              <Button
                variant="secondary"
                size="sm"
                data-testid="settings-save-kernel-config"
                loading={saveConfigMutation.isPending}
                onClick={() => saveConfigMutation.mutate()}
              >
                <Save className="h-3.5 w-3.5" />
                {t("settings.kernels.saveDownloadConfig")}
              </Button>
            </div>
          </div>
        )}
      </div>

      {/* Delete Kernel Confirmation (BYO explains record-only removal!) */}
      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={t("settings.kernels.deleteTitle")}
        description={
          deleteTarget?.binary_path_override
            ? t("settings.kernels.byoDeleteConfirm", {
                version: deleteTarget.version,
              })
            : deleteTarget && kernelEngine(deleteTarget) === "chromium"
              ? t("settings.kernels.chromiumDeleteConfirm", {
                  version: deleteTarget.version,
                })
              : t("settings.kernels.deleteConfirm", {
                  version: deleteTarget?.version ?? "",
                })
        }
        confirmLabel={t("common.delete")}
        variant="danger"
        loading={deleteKernelMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            deleteKernelMutation.mutate(deleteTarget.version);
          }
        }}
      />

      {/* Offline Archive Manual Path Fallback Dialog */}
      <Dialog
        open={offlineModalOpen}
        onOpenChange={(open) => {
          setOfflineModalOpen(open);
          if (!open) {
            setOfflineError(null);
          }
        }}
      >
        <DialogContent
          aria-describedby={undefined}
          className="max-w-[460px]"
          closeLabel={t("common.close")}
        >
          <form
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
            onSubmit={(e) => {
              e.preventDefault();
              const trimmed = offlineZipPath.trim();
              if (!trimmed) return;
              importOfflineMutation.mutate({
                archivePath: trimmed,
                engine: activeEngineTab,
                dialect: offlineDialect,
              });
            }}
          >
            <DialogHeader className="shrink-0">
              <DialogTitle>
                {isChromiumTab
                  ? t("settings.kernels.chromiumImportOffline")
                  : t("settings.kernels.importOffline")}
              </DialogTitle>
            </DialogHeader>
            <DialogBody className="min-h-0 space-y-3">
              <PathInput
                value={offlineZipPath}
                onChange={(e) => {
                  setOfflineZipPath(e.target.value);
                  if (offlineError) setOfflineError(null);
                }}
                placeholder={
                  isChromiumTab
                    ? t("settings.kernels.chromiumOfflinePlaceholder")
                    : t("settings.kernels.offlinePathPlaceholder")
                }
                aria-label={
                  isChromiumTab
                    ? t("settings.kernels.chromiumImportOffline")
                    : t("settings.kernels.importOffline")
                }
                error={offlineError !== null}
                disabled={importOfflineMutation.isPending}
                onBrowse={handleBrowseOfflineInModal}
              />

              {isChromiumTab && (
                <div className="space-y-1">
                  <label className="block text-[12px] font-medium text-text-secondary">
                    {t("settings.kernels.byoDialect")}
                  </label>
                  <Select
                    value={offlineDialect}
                    onValueChange={(val) =>
                      setOfflineDialect(val as ChromiumDialect)
                    }
                  >
                    <SelectTrigger data-testid="offline-chromium-dialect-select">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {CHROMIUM_DIALECTS.map((d) => (
                        <SelectItem key={d} value={d}>
                          {t(`settings.kernels.dialects.${d}`)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}

              {offlineError && (
                <div
                  role="alert"
                  className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
                >
                  {offlineError}
                </div>
              )}
            </DialogBody>
            <DialogFooter className="shrink-0">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => setOfflineModalOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={!offlineZipPath.trim()}
                loading={importOfflineMutation.isPending}
              >
                {isChromiumTab
                  ? t("settings.kernels.chromiumImportOffline")
                  : t("settings.kernels.importOffline")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* BYO Custom Local Chromium Binary Registration Dialog */}
      <Dialog
        open={byoModalOpen}
        onOpenChange={(open) => {
          if (!registerByoMutation.isPending) {
            setByoModalOpen(open);
            if (!open) setByoError(null);
          }
        }}
      >
        <DialogContent
          className="max-w-[480px]"
          closeLabel={t("common.close")}
          data-testid="byo-kernel-dialog"
        >
          <form
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
            onSubmit={(e) => {
              e.preventDefault();
              if (!byoBinaryPath.trim()) return;
              registerByoMutation.mutate();
            }}
          >
            <DialogHeader className="shrink-0">
              <DialogTitle>{t("settings.kernels.byoDialogTitle")}</DialogTitle>
              <DialogDescription>
                {t("settings.kernels.byoDialogDesc")}
              </DialogDescription>
            </DialogHeader>
            <DialogBody className="min-h-0 space-y-3">
              <div className="space-y-1">
                <label
                  htmlFor="byo-binary-path"
                  className="block text-[12px] font-medium text-text-primary"
                >
                  {t("settings.kernels.byoBinaryPath")}
                </label>
                <PathInput
                  id="byo-binary-path"
                  data-testid="byo-binary-path-input"
                  value={byoBinaryPath}
                  onChange={(e) => {
                    setByoBinaryPath(e.target.value);
                    if (byoError) setByoError(null);
                  }}
                  placeholder={t("settings.kernels.byoBinaryPlaceholder")}
                  error={byoError !== null}
                  disabled={registerByoMutation.isPending}
                  onBrowse={handleBrowseByoBinary}
                />
              </div>

              <div className="space-y-1">
                <label className="block text-[12px] font-medium text-text-primary">
                  {t("settings.kernels.byoDialect")}
                </label>
                <Select
                  value={byoDialect}
                  onValueChange={(val) =>
                    setByoDialect(val as ChromiumDialect)
                  }
                >
                  <SelectTrigger data-testid="byo-dialect-select">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {CHROMIUM_DIALECTS.map((d) => (
                      <SelectItem key={d} value={d}>
                        {t(`settings.kernels.dialects.${d}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              {byoDialect === "ovobrowser" && (
                <div
                  role="status"
                  data-testid="byo-ovobrowser-warning"
                  className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-3 py-2 text-[11.5px] leading-[1.6] text-status-warn"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{t("settings.kernels.byoOvobrowserWarning")}</span>
                </div>
              )}

              <div className="space-y-1">
                <label
                  htmlFor="byo-label-input"
                  className="block text-[12px] font-medium text-text-primary"
                >
                  {t("settings.kernels.byoLabel")}{" "}
                  <span className="font-normal text-text-muted">
                    ({t("common.optional")})
                  </span>
                </label>
                <Input
                  id="byo-label-input"
                  data-testid="byo-label-input"
                  value={byoLabel}
                  onChange={(e) => setByoLabel(e.target.value)}
                  placeholder={t("settings.kernels.byoLabelPlaceholder")}
                />
              </div>

              {byoError && (
                <div
                  role="alert"
                  className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
                >
                  {byoError}
                </div>
              )}
            </DialogBody>
            <DialogFooter className="shrink-0">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={registerByoMutation.isPending}
                onClick={() => setByoModalOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                data-testid="byo-submit-btn"
                disabled={!byoBinaryPath.trim()}
                loading={registerByoMutation.isPending}
              >
                {t("settings.kernels.registerByo")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
