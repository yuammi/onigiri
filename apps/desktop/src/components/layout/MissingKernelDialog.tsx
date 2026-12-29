import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Download, RotateCcw, Settings2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui";
import { api, type AppBootstrap } from "@/lib/api";
import { DEFAULT_BRAND } from "@/lib/brand";
import { formatAppError } from "@/lib/errors";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface MissingKernelDialogProps {
  bootstrap: AppBootstrap;
}

/**
 * Shared modal shown when launching a profile fails because its browser kernel
 * or pinned kernel version is unavailable locally. Performs zero outbound
 * network calls on open; fetching/downloading happens strictly on user click.
 */
export function MissingKernelDialog({ bootstrap }: MissingKernelDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const prompt = useUiStore((s) => s.missingKernelPrompt);
  const closeMissingKernelPrompt = useUiStore(
    (s) => s.closeMissingKernelPrompt
  );
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);
  const kernelDownload = useUiStore((s) => s.kernelDownload);
  const setKernelDownload = useUiStore((s) => s.setKernelDownload);
  const pushToast = useUiStore((s) => s.pushToast);

  const [busy, setBusy] = React.useState(false);
  const [switchingDefault, setSwitchingDefault] = React.useState(false);
  const busyRef = React.useRef(false);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const isDownloading =
    kernelDownload !== null &&
    (kernelDownload.phase === "downloading" ||
      kernelDownload.phase === "verifying" ||
      kernelDownload.phase === "extracting");

  const chromiumRepo =
    bootstrap.brand.upstream_chromium_repo ||
    DEFAULT_BRAND.upstream_chromium_repo ||
    "heretic-tech/apostate";
  const camoufoxRepo =
    bootstrap.brand.upstream_kernel_repo ||
    DEFAULT_BRAND.upstream_kernel_repo ||
    "daijro/camoucat";

  const engine = prompt?.engine ?? "camoufox";
  const engineLabel =
    engine === "chromium" ? t("engines.chromium") : t("engines.camoufox");
  const isBatch = Boolean(prompt?.failedCount && prompt.failedCount > 1);
  const isPinnedMissing =
    !isBatch &&
    Boolean(prompt?.missingVersion && prompt.errorCode === "KERNEL_NOT_FOUND");
  const activeDefaultVersion =
    engine === "chromium"
      ? (bootstrap.active_chromium_kernel?.version ?? null)
      : (bootstrap.active_kernel?.version ?? null);
  const canUseDefault =
    !isBatch &&
    Boolean(prompt?.missingVersion && prompt.profileId && activeDefaultVersion);

  const repo = engine === "chromium" ? chromiumRepo : camoufoxRepo;
  const license = engine === "chromium" ? "GPL-3.0" : "MPL-2.0";

  const title = isPinnedMissing
    ? t("missingKernel.titlePinned")
    : t("missingKernel.title", { engine: engineLabel });

  const description = (() => {
    if (!prompt) {
      return "";
    }
    if (prompt.failedCount && prompt.failedCount > 1) {
      return t("missingKernel.descBatch", {
        count: prompt.failedCount,
        engine: engineLabel,
      });
    }
    if (prompt.errorCode === "KERNEL_BINARY_MISSING") {
      return t("missingKernel.descBinaryMissing", {
        name: prompt.profileName || engineLabel,
        engine: engineLabel,
      });
    }
    if (prompt.errorCode === "KERNEL_NOT_FOUND" && prompt.missingVersion) {
      return t("missingKernel.descPinned", {
        name: prompt.profileName || engineLabel,
        version: prompt.missingVersion,
      });
    }
    if (prompt.profileName) {
      return t("missingKernel.descEngine", {
        name: prompt.profileName,
        engine: engineLabel,
      });
    }
    return t("missingKernel.descEngineGeneric", { engine: engineLabel });
  })();

  const handleClose = () => {
    if (busyRef.current || switchingDefault) {
      return;
    }
    closeMissingKernelPrompt();
  };

  const handleOpenSettings = () => {
    if (!prompt || busyRef.current || switchingDefault) {
      return;
    }
    const targetEngine = prompt.engine;
    closeMissingKernelPrompt();
    openSettingsSection("kernels", targetEngine);
  };

  const handleUseDefault = async () => {
    if (
      !prompt ||
      !prompt.profileId ||
      !activeDefaultVersion ||
      switchingDefault ||
      busyRef.current
    ) {
      return;
    }
    const targetProfileId = prompt.profileId;
    const targetName = prompt.profileName || engineLabel;
    setSwitchingDefault(true);
    try {
      await api.updateProfile(targetProfileId, { kernel_version: null });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message: t("missingKernel.switchedToDefaultToast", {
          name: targetName,
        }),
        tone: "success",
      });
      closeMissingKernelPrompt();
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      if (mountedRef.current) {
        setSwitchingDefault(false);
      }
    }
  };

  const handleDownload = async () => {
    if (!prompt || isDownloading || busyRef.current || switchingDefault) {
      return;
    }
    const targetEngine = prompt.engine;
    const missingVersion = isBatch ? null : prompt.missingVersion;
    const mirrorUrl = bootstrap.settings.kernel_mirror_url ?? null;
    const proxyId = bootstrap.settings.kernel_download_proxy_id ?? null;

    busyRef.current = true;
    setBusy(true);
    let downloadStarted = false;
    let startedVersion: string | null = null;

    try {
      const releases =
        targetEngine === "chromium"
          ? await api.fetchRemoteKernels(
              mirrorUrl,
              proxyId,
              "chromium",
              chromiumRepo
            )
          : await api.fetchRemoteKernels(mirrorUrl, proxyId);

      const target = missingVersion
        ? releases.find(
            (r) =>
              r.version === missingVersion ||
              r.tag_name === missingVersion ||
              r.chromium_version === missingVersion
          )
        : releases[0];

      if (!target) {
        pushToast({
          message: missingVersion
            ? t("missingKernel.versionUnavailableToast", {
                version: missingVersion,
              })
            : t("settings.kernels.remoteEmpty"),
          tone: "warning",
        });
        return;
      }

      downloadStarted = true;
      startedVersion = target.version;
      setKernelDownload(
        {
          version: target.version,
          phase: "downloading",
          downloaded_bytes: 0,
          total_bytes: target.size_bytes || null,
          speed_bps: 0,
          error: null,
        },
        targetEngine
      );
      closeMissingKernelPrompt();
      busyRef.current = false;
      if (mountedRef.current) {
        setBusy(false);
      }

      const installed =
        targetEngine === "chromium"
          ? await api.downloadKernel(
              target.version,
              mirrorUrl,
              proxyId,
              "chromium",
              target.source_repo ?? chromiumRepo
            )
          : await api.downloadKernel(target.version, mirrorUrl, proxyId);

      if (useUiStore.getState().kernelDownload?.version === target.version) {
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
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      if (!downloadStarted) {
        busyRef.current = false;
        if (mountedRef.current) {
          setBusy(false);
        }
      }
    }
  };

  const downloadLabel = busy
    ? t("missingKernel.downloadingBtn")
    : !isBatch && prompt?.missingVersion
      ? t("missingKernel.downloadPinnedBtn", {
          version: prompt.missingVersion,
        })
      : t("missingKernel.downloadLatestBtn", { engine: engineLabel });

  return (
    <Dialog
      open={prompt !== null}
      onOpenChange={(open) => {
        if (!open) {
          handleClose();
        }
      }}
    >
      <DialogContent
        className="max-w-[460px]"
        closeLabel={t("common.close")}
        data-testid="missing-kernel-dialog"
      >
        <DialogHeader className="pb-0">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-status-warn" />
            <DialogTitle>{title}</DialogTitle>
          </div>
        </DialogHeader>

        <DialogBody className="space-y-2.5 [overflow-wrap:anywhere]">
          <DialogDescription>{description}</DialogDescription>
          <p className="text-[11.5px] leading-[1.6] text-text-secondary">
            {t("missingKernel.upstreamNote", { repo, license })}
          </p>
          {isDownloading && !busy && (
            <p className="text-[11.5px] text-text-muted">
              {t("missingKernel.downloadBusyHint")}
            </p>
          )}
        </DialogBody>

        <DialogFooter className="flex-wrap justify-end gap-2">
          <Button
            variant="ghost"
            size="sm"
            data-testid="missing-kernel-open-settings-btn"
            disabled={busy || switchingDefault}
            onClick={handleOpenSettings}
          >
            <Settings2 className="h-3.5 w-3.5" />
            {t("missingKernel.openSettingsBtn")}
          </Button>
          {canUseDefault && activeDefaultVersion && (
            <Button
              variant="secondary"
              size="sm"
              data-testid="missing-kernel-use-default-btn"
              disabled={busy || switchingDefault}
              loading={switchingDefault}
              onClick={() => void handleUseDefault()}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {t("missingKernel.useDefaultBtn", {
                version: activeDefaultVersion,
              })}
            </Button>
          )}
          <Button
            variant="primary"
            size="sm"
            data-testid="missing-kernel-download-btn"
            disabled={isDownloading || busy || switchingDefault}
            loading={busy}
            onClick={() => void handleDownload()}
          >
            <Download className="h-3.5 w-3.5" />
            {downloadLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
