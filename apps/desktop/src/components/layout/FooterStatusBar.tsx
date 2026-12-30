import { WorkButtons } from "@/features/work/WorkCenter";
import { createContext, type Ref } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Activity, Keyboard, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { StableLabel } from "@/components/ui/StableLabel";
import { SimpleTooltip } from "@/components/ui";
import { api, type RuntimeMode, type VaultStatus } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

// Pages can place contextual controls next to the global running count.
export const FooterActions = createContext<HTMLSpanElement | null>(null);

export interface FooterStatusBarProps {
  actionsRef?: Ref<HTMLSpanElement>;
  runningCount: number;
  runtimeMode?: RuntimeMode;
  vaultStatus?: VaultStatus;
  proxyCount?: number;
}

export function FooterStatusBar({
  actionsRef,
  runningCount,
  runtimeMode = "installed",
  vaultStatus,
  proxyCount = 0,
}: FooterStatusBarProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const proxyBatchCheck = useUiStore((s) => s.proxyBatchCheck);
  const startProxyBatchCheck = useUiStore((s) => s.startProxyBatchCheck);
  const clearProxyBatchCheck = useUiStore((s) => s.clearProxyBatchCheck);
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);
  const setShortcutsDialogOpen = useUiStore((s) => s.setShortcutsDialogOpen);
  const pushToast = useUiStore((s) => s.pushToast);

  const checkAllMutation = useMutation({
    mutationFn: () => {
      if (proxyCount > 0) {
        startProxyBatchCheck(proxyCount);
      }
      return api.checkAllProxies();
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      clearProxyBatchCheck();
      pushToast({ message: t("proxies.checkedToast"), tone: "success" });
    },
    onError: (err) => {
      clearProxyBatchCheck();
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const isChecking =
    checkAllMutation.isPending || Boolean(proxyBatchCheck?.inProgress);

  const portableUnprotected = Boolean(vaultStatus?.portable_unprotected);
  const modeLabel =
    runtimeMode === "portable"
      ? t("statusBar.modePortable")
      : t("statusBar.modeInstalled");

  return (
    <footer
      aria-label="Status bar"
      className="cfm-statusbar flex h-[38px] shrink-0 items-center justify-between gap-2 bg-bg-canvas shadow-[inset_0_1px_var(--border-hairline)] px-(--page-gutter) text-[11.5px] text-text-muted select-none"
    >
      {/* Left status pills */}
      <div className="flex min-w-0 items-center gap-2 whitespace-nowrap">
        <div
          data-testid="footer-running-count"
          className="inline-flex items-center gap-1.5 text-[11px] tabular-nums text-text-secondary"
        >
          <span
            aria-hidden="true"
            className={cn(
              "h-1.5 w-1.5 rounded-full",
              runningCount > 0
                ? "bg-status-ok"
                : "border border-status-idle bg-transparent"
            )}
          />
          <StableLabel reserve={t("statusBar.runningCount", { count: 99 })}>
            {t("statusBar.runningCount", { count: runningCount })}
          </StableLabel>
        </div>

        <span ref={actionsRef} className="inline-flex empty:hidden" />
        <SimpleTooltip
          content={
            portableUnprotected
              ? t("statusBar.portableUnprotectedHint")
              : undefined
          }
          disabled={!portableUnprotected}
        >
          <button
            type="button"
            data-testid="footer-runtime-mode"
            title={modeLabel}
            onClick={() =>
              openSettingsSection(portableUnprotected ? "vault" : "general")
            }
            className={cn(
              "inline-flex min-w-0 h-[24px] items-center gap-1 rounded-[var(--radius-sm)] px-1.5 text-[11.5px] font-medium transition-colors",
              portableUnprotected
                ? "bg-status-warn-bg text-status-warn border border-status-warn-border hover:opacity-90"
                : "text-text-muted hover:bg-bg-surface-hover hover:text-text-primary"
            )}
          >
            {portableUnprotected && (
              <span
                aria-hidden="true"
                className="h-1.5 w-1.5 rounded-full bg-status-warn"
              />
            )}
            <span className="truncate">{portableUnprotected ? t("statusBar.unprotected") : modeLabel}</span>
          </button>
        </SimpleTooltip>
      </div>

      {/* Right actions */}
      <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
        <WorkButtons />
        <button
          type="button"
          data-testid="footer-shortcuts-btn"
          aria-label={t("shortcuts.trigger")}
          onClick={() => setShortcutsDialogOpen(true)}
          className="inline-flex h-[24px] items-center gap-1.5 rounded-[var(--radius-sm)] px-1.5 text-[11.5px] font-medium text-text-muted transition-colors hover:bg-bg-surface-hover hover:text-text-primary"
        >
          <Keyboard aria-hidden="true" className="size-[13px]" />
          <span className="hidden sm:inline @max-[535px]/statusbar:sr-only">{t("shortcuts.trigger")}</span>
        </button>

        <button
          type="button"
          data-testid="footer-check-all-proxies"
          title={t("statusBar.checkAllProxies")}
          disabled={isChecking}
          onClick={() => checkAllMutation.mutate()}
          className={cn(
            "inline-flex h-[24px] items-center gap-1.5 rounded-[var(--radius-sm)] px-1.5 text-[11.5px] font-medium text-text-muted transition-colors",
            "hover:bg-bg-surface-hover hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-50"
          )}
        >
          {isChecking ? (
            <RefreshCw className="h-3 w-3 animate-spin text-text-primary" />
          ) : (
            <Activity aria-hidden="true" className="size-[13px]" />
          )}
          <span className="tabular-nums @max-[460px]/statusbar:sr-only">
            {isChecking && proxyBatchCheck && proxyBatchCheck.total > 0
              ? t("statusBar.checkingProxiesProgress", {
                  completed: proxyBatchCheck.completed,
                  total: proxyBatchCheck.total,
                })
              : t("statusBar.checkAllProxies")}
          </span>
        </button>
      </div>
    </footer>
  );
}
