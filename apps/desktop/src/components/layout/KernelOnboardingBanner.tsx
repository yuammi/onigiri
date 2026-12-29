import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Download, FolderInput, Settings2, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Badge, Button } from "@/components/ui";
import {
  api,
  type AppSettings,
  type BrandConfig,
  type EngineKind,
  type KernelRecord,
} from "@/lib/api";
import { DEFAULT_BRAND } from "@/lib/brand";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { formatBytes, formatSpeed } from "@/lib/format";
import { isTauriInvokeAvailable, pickOpenFile } from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface KernelOnboardingBannerProps {
  activeKernel: KernelRecord | null;
  initialEngine?: EngineKind;
  activeChromiumKernel?: KernelRecord | null;
  settings?: AppSettings;
  brand?: BrandConfig;
}

export function KernelOnboardingBanner({
  activeKernel,
  initialEngine = "camoufox",
  activeChromiumKernel = null,
  settings,
  brand = DEFAULT_BRAND,
}: KernelOnboardingBannerProps) {
  const { t } = useTranslation();
  const enginePill = useSelectionPill();
  const queryClient = useQueryClient();

  const kernelDownload = useUiStore((s) => s.kernelDownload);
  const kernelDownloadEngine = useUiStore((s) => s.kernelDownloadEngine);
  const setKernelDownload = useUiStore((s) => s.setKernelDownload);
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);
  const pushToast = useUiStore((s) => s.pushToast);

  const [selectedEngine, setSelectedEngine] =
    React.useState<EngineKind>(initialEngine);
  const [startingDownload, setStartingDownload] = React.useState(false);
  const [importingZip, setImportingZip] = React.useState(false);
  const [cancelling, setCancelling] = React.useState(false);

  const chromiumRepo =
    brand.upstream_chromium_repo ||
    DEFAULT_BRAND.upstream_chromium_repo ||
    "heretic-tech/apostate";

  const isDownloading =
    kernelDownload !== null &&
    (kernelDownload.phase === "downloading" ||
      kernelDownload.phase === "verifying" ||
      kernelDownload.phase === "extracting");

  const hasAnyActiveKernel =
    activeKernel !== null || activeChromiumKernel !== null;

  if (hasAnyActiveKernel && !isDownloading) {
    return null;
  }

  const handleDownloadLatest = async () => {
    if (startingDownload || isDownloading) {
      return;
    }
    const targetEngine = selectedEngine;
    setStartingDownload(true);
    let downloadStarted = false;
    let startedVersion: string | null = null;
    try {
      const mirrorUrl = settings?.kernel_mirror_url ?? null;
      const proxyId = settings?.kernel_download_proxy_id ?? null;
      const releases =
        targetEngine === "chromium"
          ? await api.fetchRemoteKernels(
              mirrorUrl,
              proxyId,
              "chromium",
              chromiumRepo
            )
          : await api.fetchRemoteKernels(mirrorUrl, proxyId);
      const latest = releases[0];
      if (!latest) {
        pushToast({
          message: t("settings.kernels.remoteEmpty"),
          tone: "warning",
        });
        return;
      }

      downloadStarted = true;
      startedVersion = latest.version;
      setKernelDownload(
        {
          version: latest.version,
          phase: "downloading",
          downloaded_bytes: 0,
          total_bytes: latest.size_bytes || null,
          speed_bps: 0,
          error: null,
        },
        targetEngine
      );

      const installed =
        targetEngine === "chromium"
          ? await api.downloadKernel(
              latest.version,
              mirrorUrl,
              proxyId,
              "chromium",
              latest.source_repo ?? chromiumRepo
            )
          : await api.downloadKernel(latest.version, mirrorUrl, proxyId);
      if (useUiStore.getState().kernelDownload?.version === latest.version) {
        setKernelDownload(null);
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message:
          targetEngine === "chromium"
            ? t("settings.kernels.chromiumDownloadedToast", {
                version: installed.version,
              })
            : t("settings.kernels.downloadedToast", {
                version: installed.version,
              }),
        tone: "success",
      });
    } catch (err) {
      if (
        downloadStarted &&
        startedVersion !== null &&
        useUiStore.getState().kernelDownload?.version === startedVersion
      ) {
        setKernelDownload(null);
      }
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    } finally {
      setStartingDownload(false);
    }
  };

  const handleImportZip = async () => {
    if (importingZip) {
      return;
    }
    const targetEngine = selectedEngine;
    const filters =
      targetEngine === "chromium"
        ? [{ name: "Chromium Kernel Archive", extensions: ["zip", "zst"] }]
        : [{ name: "Camoucat Kernel Archive", extensions: ["zip"] }];

    const zipPath = await pickOpenFile({
      title: t("settings.kernels.importOffline"),
      filters,
    });
    if (!zipPath) {
      if (!isTauriInvokeAvailable()) {
        openSettingsSection("kernels", targetEngine);
      }
      return;
    }

    setImportingZip(true);
    try {
      const installed =
        targetEngine === "chromium"
          ? await api.importOfflineKernel(zipPath, null, "chromium", "apostate")
          : await api.importOfflineKernel(zipPath);
      void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message: t("settings.kernels.importedToast", {
          version: installed.version,
        }),
        tone: "success",
      });
    } catch (err) {
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    } finally {
      setImportingZip(false);
    }
  };

  const handleCancel = async () => {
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

  if (isDownloading && kernelDownload) {
    const percent =
      kernelDownload.total_bytes && kernelDownload.total_bytes > 0
        ? Math.min(
            100,
            Math.round(
              (kernelDownload.downloaded_bytes / kernelDownload.total_bytes) *
                100
            )
          )
        : null;

    return (
      <div
        data-testid="kernel-onboarding-banner"
        className="shrink-0 bg-bg-surface-subtle py-2.5"
      >
        <div className="mx-auto w-full max-w-[1280px] px-5 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <Download className="h-4 w-4 shrink-0 text-accent" />
            <span className="truncate text-[13px] font-medium text-text-primary">
              {kernelDownloadEngine === "chromium"
                ? t("nav.kernelDownloading", {
                    version: kernelDownload.version,
                  })
                : t("kernelBanner.downloadingTitle", {
                    version: kernelDownload.version,
                  })}
            </span>
            <Badge variant="accent">
              {t(`settings.kernels.phase.${kernelDownload.phase}`)}
            </Badge>
          </div>

          <div className="flex shrink-0 items-center gap-3">
            <span className="text-[11px] tabular-nums text-text-secondary">
              {formatBytes(kernelDownload.downloaded_bytes)}
              {kernelDownload.total_bytes
                ? ` / ${formatBytes(kernelDownload.total_bytes)}`
                : ""}
              {percent !== null ? ` (${percent}%)` : ""}
              {kernelDownload.speed_bps > 0
                ? ` · ${formatSpeed(kernelDownload.speed_bps)}`
                : ""}
            </span>
            <Button
              variant="secondary"
              size="xs"
              loading={cancelling}
              onClick={() => void handleCancel()}
            >
              <X className="h-3 w-3" />
              {t("kernelBanner.cancel")}
            </Button>
          </div>
        </div>

          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-border-hairline">
            <div
              className="h-full bg-accent transition-[width] duration-150"
              style={{
                width: percent !== null ? `${percent}%` : "35%",
              }}
            />
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      data-testid="kernel-onboarding-banner"
      className="shrink-0 bg-status-warn-bg py-2.5"
    >
      <div className="mx-auto flex w-full max-w-[1280px] flex-wrap items-center justify-between gap-3 px-5 sm:px-6">
      <div className="flex min-w-0 items-center gap-2.5">
        <AlertTriangle className="h-4 w-4 shrink-0 text-status-warn" />
        <div className="min-w-0">
          <div className="text-[13px] font-medium text-text-primary">
            {t("kernelBanner.missingTitle", { engine: t(`engines.${selectedEngine}`) })}
          </div>
          <div className="mt-1 text-[12px] leading-[1.6] text-text-secondary">
            {t("kernelBanner.missingDesc")}
          </div>
        </div>
      </div>

      <div className="flex max-w-full flex-wrap items-center gap-1.5">
        <div
          role="radiogroup"
          aria-label={t("onboarding.engineLabel")}
          className="inline-flex items-center cfm-segments"
        >
          {(
            [
              { kind: "camoufox", license: "MPL-2.0" },
              { kind: "chromium", license: "GPL-3.0" },
            ] as const
          ).map(({ kind, license }) => {
            const active = selectedEngine === kind;
            return (
              <button
                key={kind}
                type="button"
                role="radio"
                aria-checked={active}
                data-testid={`onboarding-engine-${kind}`}
                disabled={startingDownload || importingZip}
                onClick={() => setSelectedEngine(kind)}
                className={cn(
                  "relative isolate inline-flex h-6 items-center gap-1 px-2 text-[11px]",
                  "rounded-full transition-colors",
                  active
                    ? "font-medium text-text-primary"
                    : "text-text-secondary hover:text-text-primary"
                )}
              >
                {active && enginePill}
                <span>{t(`engines.${kind}`)}</span>
                <span className="text-[10px] text-text-muted">{license}</span>
              </button>
            );
          })}
        </div>
        <Button
          variant="primary"
          size="xs"
          loading={startingDownload}
          onClick={() => void handleDownloadLatest()}
        >
          <Download className="h-3.5 w-3.5" />
          {startingDownload
            ? t("kernelBanner.fetchingLatest")
            : selectedEngine === "chromium"
              ? t("onboarding.downloadEngineBtn", {
                  engine: t("engines.chromium"),
                })
              : t("kernelBanner.downloadLatest")}
        </Button>
        <Button
          variant="secondary"
          size="xs"
          onClick={() => openSettingsSection("kernels", selectedEngine)}
        >
          <Settings2 className="h-3.5 w-3.5" />
          {t("kernelBanner.configureMirror")}
        </Button>
        <Button
          variant="secondary"
          size="xs"
          loading={importingZip}
          onClick={() => void handleImportZip()}
        >
          <FolderInput className="h-3.5 w-3.5" />
          {selectedEngine === "chromium"
            ? t("onboarding.importEngineBtn")
            : t("kernelBanner.importZip")}
        </Button>
      </div>
      </div>
    </div>
  );
}
