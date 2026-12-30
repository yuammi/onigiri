import { WorkCenter } from "@/features/work/WorkCenter";
import { WorkspaceBoundary } from "@/components/ui/WorkspaceBoundary";
import * as React from "react";
import { Download } from "lucide-react";
import { AnimatePresence, m } from "motion/react";
import { useTranslation } from "react-i18next";
import { ToastViewport } from "@/components/ui";
import type {
  AppBootstrapCounts,
  BrandConfig,
  GroupWithCount,
  KernelRecord,
  RuntimeMode,
  VaultStatus,
} from "@/lib/api";
import { formatBytes, formatSpeed } from "@/lib/format";
import { MOTION_DURATION, MOTION_EASE_OUT, useMotionAllowed } from "@/lib/motion";
import { useUiStore } from "@/stores/uiStore";
import { FooterActions, FooterStatusBar } from "./FooterStatusBar";
import { WindowTitleBar } from "./WindowTitleBar";

export interface AppShellProps {
  brand?: BrandConfig;
  counts?: AppBootstrapCounts;
  groups?: GroupWithCount[];
  activeKernel?: KernelRecord | null;
  vaultStatus?: VaultStatus;
  runtimeMode?: RuntimeMode;
  runningCount: number;
  onLockVault?: () => void;
  children: React.ReactNode;
}

/** Keep the title bar, scrolling page and status bar on one canvas at every window size. */
export function AppShell({
  brand,
  counts,
  vaultStatus,
  runtimeMode,
  runningCount,
  onLockVault,
  children,
}: AppShellProps) {
  const { t } = useTranslation();
  const motionAllowed = useMotionAllowed();
  const [workspace, setWorkspace] = React.useState<HTMLElement | null>(null);
  const [footerActions, setFooterActions] = React.useState<HTMLSpanElement | null>(null);
  const activeNav = useUiStore((s) => s.activeNav);
  const navDirection = useUiStore((s) => s.navDirection);
  const activeSettingsSection = useUiStore((s) => s.activeSettingsSection);
  const kernelDownload = useUiStore((s) => s.kernelDownload);
  const kernelDownloadEngine = useUiStore((s) => s.kernelDownloadEngine);
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);

  const isViewingKernelsSettings =
    activeNav === "settings" && activeSettingsSection === "kernels";

  const showFloatingDownload =
    !isViewingKernelsSettings &&
    kernelDownload !== null &&
    (kernelDownload.phase === "downloading" ||
      kernelDownload.phase === "verifying" ||
      kernelDownload.phase === "extracting");

  const downloadPercent =
    showFloatingDownload &&
    kernelDownload.total_bytes &&
    kernelDownload.total_bytes > 0
      ? Math.min(
          100,
          Math.round(
            (kernelDownload.downloaded_bytes / kernelDownload.total_bytes) * 100
          )
        )
      : null;

  return (
    <WorkCenter>
    <div className="relative flex h-full w-full flex-col overflow-hidden bg-bg-canvas text-text-primary">
      <WindowTitleBar
        brand={brand}
        counts={counts}
        vaultStatus={vaultStatus}
        onLockVault={onLockVault}
        showNavigation
      />

      <main ref={setWorkspace} tabIndex={-1} className="relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
        <m.div
          key={activeNav}
          initial={
            motionAllowed
              ? { x: navDirection * 6 }
              : false
          }
          animate={{ x: 0 }}
          transition={
            motionAllowed
              ? { duration: MOTION_DURATION.base, ease: MOTION_EASE_OUT }
              : { duration: 0 }
          }
          className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
        >
          <FooterActions.Provider value={footerActions}>
            <WorkspaceBoundary.Provider value={workspace ?? undefined}>
              {children}
            </WorkspaceBoundary.Provider>
          </FooterActions.Provider>
        </m.div>
      </main>

      <FooterStatusBar
        actionsRef={setFooterActions}
        runningCount={runningCount}
        runtimeMode={runtimeMode}
        vaultStatus={vaultStatus}
        proxyCount={counts?.proxies}
      />

      {/* Frosted Floating Kernel Download Pill (only visible during active downloads) */}
      <AnimatePresence>
        {showFloatingDownload && kernelDownload && (
          <m.button
            type="button"
            data-testid="floating-kernel-download"
            initial={motionAllowed ? { opacity: 0, y: 10, scale: 0.96 } : false}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={motionAllowed ? { opacity: 0, y: 8, scale: 0.97 } : { opacity: 0 }}
            transition={{ duration: MOTION_DURATION.base, ease: MOTION_EASE_OUT }}
            onClick={() =>
              openSettingsSection(
                "kernels",
                kernelDownloadEngine ?? undefined
              )
            }
            className="cfm-material-popover cfm-press fixed bottom-[44px] right-4 z-30 flex w-[256px] flex-col gap-1.5 rounded-[var(--radius-popover)] border border-border-hairline px-3.5 py-2.5 text-left shadow-popover transition-colors hover:border-border-strong"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="flex min-w-0 items-center gap-1.5 text-[11.5px] font-medium text-text-primary">
                <Download className="h-3.5 w-3.5 shrink-0 animate-pulse text-text-secondary" />
                <span className="truncate tabular-nums">
                  {t("nav.kernelDownloading", {
                    version: kernelDownload.version,
                  })}
                </span>
              </span>
              {downloadPercent !== null && (
                <span className="shrink-0 text-[10.5px] tabular-nums text-text-muted">
                  {downloadPercent}%
                </span>
              )}
            </div>
            <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--tint-active)]">
              <div
                className="h-full rounded-full bg-cta-primary-bg transition-[width] duration-200"
                style={{ width: `${downloadPercent ?? 35}%` }}
              />
            </div>
            <div className="flex items-center justify-between text-[10.5px] tabular-nums text-text-muted">
              <span>
                {formatBytes(kernelDownload.downloaded_bytes)}
                {kernelDownload.total_bytes
                  ? ` / ${formatBytes(kernelDownload.total_bytes)}`
                  : ""}
              </span>
              <span>{formatSpeed(kernelDownload.speed_bps)}</span>
            </div>
          </m.button>
        )}
      </AnimatePresence>

      <ToastViewport />
    </div>
    </WorkCenter>
  );
}
