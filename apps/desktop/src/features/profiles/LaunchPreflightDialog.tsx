import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, RefreshCw, ShieldAlert, SlidersHorizontal } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui";
import { api, type EngineKind } from "@/lib/api";
import {
  canForceIgnoreError,
  formatAppError,
  isPreflightError,
  isVaultLockedError,
  normalizeToCfmAppError,
} from "@/lib/errors";
import { resolveMissingKernelContext } from "@/lib/kernelReleases";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface LaunchPreflightDialogProps {
  engineKind?: EngineKind;
}

export function LaunchPreflightDialog({
  engineKind = "camoufox",
}: LaunchPreflightDialogProps = {}) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const launchPreflight = useUiStore((s) => s.launchPreflight);
  const openLaunchPreflight = useUiStore((s) => s.openLaunchPreflight);
  const closeLaunchPreflight = useUiStore((s) => s.closeLaunchPreflight);
  const openMissingKernelPrompt = useUiStore((s) => s.openMissingKernelPrompt);
  const openEditProfileDrawer = useUiStore((s) => s.openEditProfileDrawer);
  const setProfileLiveStatus = useUiStore((s) => s.setProfileLiveStatus);
  const pushToast = useUiStore((s) => s.pushToast);

  const [busyAction, setBusyAction] = React.useState<"retry" | "force" | null>(
    null
  );

  const previewQuery = useQuery({
    queryKey: queryKeys.preflightPreview(launchPreflight?.profileId ?? ""),
    queryFn: () => api.previewFingerprintPreflight(launchPreflight!.profileId),
    enabled: launchPreflight !== null,
    retry: false,
  });

  if (!launchPreflight) {
    return null;
  }

  const { profileId, profileName, error, canForceIgnore } = launchPreflight;

  const extraDiagnostics = (previewQuery.data?.diagnostics ?? []).filter(
    (diag) => diag.error.code !== error.code
  );

  const handleChangeProxy = () => {
    closeLaunchPreflight();
    openEditProfileDrawer(profileId, "network", "proxy");
  };

  const runLaunch = async (forceIgnoreWarnings: boolean) => {
    if (busyAction !== null) return;
    setBusyAction(forceIgnoreWarnings ? "force" : "retry");
    setProfileLiveStatus(profileId, "starting");
    try {
      await api.launchProfile(profileId, {
        force_ignore_warnings: forceIgnoreWarnings,
      });
      setProfileLiveStatus(profileId, "running");
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.runningProfileIds,
      });
      pushToast({
        message: t("profiles.launchedToast", { name: profileName }),
        tone: "success",
      });
      closeLaunchPreflight();
    } catch (err) {
      setProfileLiveStatus(profileId, "idle");
      const appErr = normalizeToCfmAppError(err);
      const missing = resolveMissingKernelContext(appErr, engineKind);
      if (missing) {
        closeLaunchPreflight();
        openMissingKernelPrompt({
          ...missing,
          profileId,
          profileName,
        });
      } else if (isPreflightError(appErr)) {
        openLaunchPreflight({
          profileId,
          profileName,
          error: appErr,
          canForceIgnore: canForceIgnoreError(appErr),
        });
      } else if (isVaultLockedError(appErr)) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        void queryClient.invalidateQueries({ queryKey: queryKeys.vaultStatus });
        closeLaunchPreflight();
        pushToast({
          message: formatAppError(t, appErr),
          tone: "warning",
        });
      } else {
        closeLaunchPreflight();
        pushToast({
          message: formatAppError(t, appErr),
          tone: "danger",
        });
      }
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <Dialog
      open={true}
      onOpenChange={(nextOpen) => {
        if (!nextOpen && busyAction === null) {
          closeLaunchPreflight();
        }
      }}
    >
      <DialogContent
        className="max-w-[500px]"
        closeLabel={t("common.close")}
        data-testid="launch-preflight-dialog"
      >
        <DialogHeader>
          <div className="flex items-center gap-2">
            {canForceIgnore ? (
              <AlertTriangle className="h-4 w-4 shrink-0 text-status-warn" />
            ) : (
              <ShieldAlert className="h-4 w-4 shrink-0 text-status-danger" />
            )}
            <DialogTitle>{t("preflight.title")}</DialogTitle>
            <Badge variant={canForceIgnore ? "warn" : "danger"}>
              {canForceIgnore
                ? t("preflight.warningBadge")
                : t("preflight.blockingBadge")}
            </Badge>
          </div>
          <DialogDescription>
            {t("preflight.subtitle", { name: profileName })}
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-3">
          {/* Primary Preflight Diagnostic */}
          <div
            className={
              canForceIgnore
                ? "rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-3 py-2.5 text-[12px] leading-5 text-text-primary"
                : "rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2.5 text-[12px] leading-5 text-text-primary"
            }
          >
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] font-medium text-text-secondary">
                {error.code}
              </span>
            </div>
            <p className="break-words">{formatAppError(t, error)}</p>
          </div>

          {/* Optional live preflight preview details */}
          {extraDiagnostics.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                {t("preflight.diagnosticsTitle")}
              </div>
              <ul className="space-y-1.5">
                {extraDiagnostics.map((diag, idx) => (
                  <li
                    key={`${diag.error.code}-${idx}`}
                    className="flex items-start gap-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle px-2.5 py-2 text-[12px]"
                  >
                    <Badge
                      variant={
                        diag.severity === "blocking" ? "danger" : "warn"
                      }
                      className="mt-0.5 shrink-0"
                    >
                      {diag.severity === "blocking"
                        ? t("preflight.blockingBadge")
                        : t("preflight.warningBadge")}
                    </Badge>
                    <span className="min-w-0 flex-1 break-words text-text-secondary">
                      {formatAppError(t, diag.error)}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {previewQuery.data &&
            previewQuery.data.filtered_keys.length > 0 && (
              <p className="text-[11px] text-text-muted">
                {t("profileDrawer.preflightFilteredKeys", {
                  keys: previewQuery.data.filtered_keys.join(", "),
                })}
              </p>
            )}

          {canForceIgnore && (
            <p className="text-[12px] leading-[1.6] text-text-muted">
              {t("preflight.forceIgnoreHint")}
            </p>
          )}
        </DialogBody>

        <DialogFooter className="flex-wrap justify-between gap-2">
          <Button
            variant="secondary"
            size="sm"
            disabled={busyAction !== null}
            onClick={handleChangeProxy}
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            {t("preflight.changeProxy")}
          </Button>

          <div className="flex items-center gap-2">
            {canForceIgnore && (
              <Button
                variant="warning"
                size="sm"
                loading={busyAction === "force"}
                disabled={busyAction !== null && busyAction !== "force"}
                onClick={() => void runLaunch(true)}
              >
                {t("preflight.forceIgnore")}
              </Button>
            )}
            <Button
              variant="primary"
              size="sm"
              loading={busyAction === "retry"}
              disabled={busyAction !== null && busyAction !== "retry"}
              onClick={() => void runLaunch(false)}
            >
              {busyAction !== "retry" && <RefreshCw className="h-3.5 w-3.5" />}
              {t("preflight.retry")}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
