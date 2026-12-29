import * as React from "react";
import { createPortal } from "react-dom";
import { FooterActions } from "@/components/layout/FooterStatusBar";
import {
  ArrowLeftRight,
  FolderInput,
  Globe,
  Layers,
  Play,
  Shuffle,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { AnimatePresence, m } from "motion/react";
import { useTranslation } from "react-i18next";
import {
  CountryFlag,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui";
import type { GroupWithCount, ProxyNode } from "@/lib/api";
import { MOTION_SPRING, useMotionAllowed } from "@/lib/motion";
import { useUiStore } from "@/stores/uiStore";

export interface ProfileFloatingDockProps {
  selectedCount: number;
  hiddenSelectedCount: number;
  selectedIdleCount: number;
  selectedRunningCount: number;
  totalRunningCount: number;
  hasExternalRunning: boolean;
  busy: boolean;
  progress?: string;
  groups: readonly GroupWithCount[];
  proxies: readonly ProxyNode[];
  onBatchLaunch: () => void;
  onBatchStop: () => void;
  onBatchMoveGroup: (groupId: string | null) => void;
  onBatchAssignProxy: (proxyId: string | null) => void;
  onBatchTrash: () => void;
  onClearSelection: () => void;
  onStopAllRunning: () => void;
  onInvertSelection?: () => void;
  onOpenBulkEdit?: () => void;
  onOpenProxyDist?: () => void;
}

/**
 * Studio floating frosted bottom dock:
 * - When profiles are checked: displays selection count (including hidden-by-filter notice)
 *   and batch actions (Launch / Stop / Move group / Assign proxy / Move to Trash / Clear).
 * - Otherwise, when ≥ 1 profile is running: displays a compact calm running indicator + Stop All.
 */
export function ProfileFloatingDock({
  selectedCount,
  hiddenSelectedCount,
  selectedIdleCount,
  selectedRunningCount,
  totalRunningCount,
  hasExternalRunning,
  busy,
  progress,
  groups,
  proxies,
  onBatchLaunch,
  onBatchStop,
  onBatchMoveGroup,
  onBatchAssignProxy,
  onBatchTrash,
  onClearSelection,
  onStopAllRunning,
  onInvertSelection,
  onOpenBulkEdit,
  onOpenProxyDist,
}: ProfileFloatingDockProps) {
  const { t } = useTranslation();
  const motionAllowed = useMotionAllowed();
  const setBottomDockVisible = useUiStore((s) => s.setBottomDockVisible);

  const showSelectionDock = selectedCount > 0;
  const showRunningPill = !showSelectionDock && totalRunningCount > 0;
  const footer = React.useContext(FooterActions);

  React.useEffect(() => {
    setBottomDockVisible(showSelectionDock);
    return () => {
      setBottomDockVisible(false);
    };
  }, [setBottomDockVisible, showSelectionDock]);

  if (showRunningPill) {
    const controls = (
      <span data-testid="profiles-running-dock" className="inline-flex items-center gap-1 text-[11px]">
        {hasExternalRunning && (
          <span>{t("profiles.dock.managedSummary", { count: totalRunningCount })}</span>
        )}
        <button
          type="button"
          data-testid="dock-stop-all"
          disabled={busy}
          onClick={onStopAllRunning}
          className="cfm-press h-6 rounded-full bg-[var(--tint-subtle)] px-2.5 font-medium text-text-secondary transition-colors hover:bg-status-danger-bg hover:text-status-danger disabled:opacity-45"
        >
          {t(hasExternalRunning ? "profiles.dock.stopManaged" : "profiles.dock.stopAll")}
        </button>
      </span>
    );
    return footer ? createPortal(controls, footer) : controls;
  }

  return (
    <div className="pointer-events-none relative z-20 flex shrink-0 justify-center px-4 py-3 empty:hidden">
      <AnimatePresence mode="wait" initial={false}>
        {showSelectionDock && (
          <m.div
            key="selection-dock"
            role="toolbar"
            aria-label={t("profiles.dock.toolbarLabel")}
            data-testid="profiles-floating-dock"
            initial={motionAllowed ? { opacity: 0, y: 12, scale: 0.96 } : false}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={
              motionAllowed
                ? { opacity: 0, y: 10, scale: 0.97, transition: { duration: 0.14 } }
                : { opacity: 0, transition: { duration: 0 } }
            }
            transition={motionAllowed ? MOTION_SPRING.dock : { duration: 0 }}
            className="cfm-studio-dock pointer-events-auto flex max-w-full flex-wrap items-center justify-center gap-1 rounded-[var(--radius-dock)] px-2.5 py-1.5 text-[12px] text-text-primary sm:rounded-full"
          >
            <span className="inline-flex items-center gap-1.5 pl-1.5 pr-3 font-semibold tabular-nums">
              <span role="status">{progress ?? t("profiles.dock.selectedCount", { count: selectedCount })}</span>
              {hiddenSelectedCount > 0 && (
                <span className="rounded-full bg-[var(--tint-hover)] px-1.5 py-0.5 text-[10px] font-medium text-text-muted">
                  {t("profiles.dock.hiddenCount", { count: hiddenSelectedCount })}
                </span>
              )}
            </span>

            {selectedIdleCount > 0 && (
              <button
                type="button"
                data-testid="dock-batch-launch"
                disabled={busy}
                onClick={onBatchLaunch}
                className="cfm-press cfm-cta-sculpted inline-flex h-7 items-center gap-1 rounded-full px-3 text-[11.5px] font-medium disabled:opacity-45"
              >
                <Play className="h-2.5 w-2.5 fill-current" />
                <span>{t("profiles.dock.launch")}</span>
              </button>
            )}

            {selectedRunningCount > 0 && (
              <button
                type="button"
                data-testid="dock-batch-stop"
                disabled={busy}
                onClick={onBatchStop}
                className="cfm-press inline-flex h-7 items-center gap-1 rounded-full bg-[var(--tint-hover)] px-2.5 text-[11.5px] font-medium text-text-primary transition-colors hover:bg-[var(--tint-active)] disabled:opacity-45"
              >
                <Square className="h-2.5 w-2.5 fill-current" />
                <span>{t("profiles.dock.stop")}</span>
              </button>
            )}

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  type="button"
                  data-testid="dock-batch-group"
                  disabled={busy}
                  className="cfm-press inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-[11.5px] font-medium text-text-secondary transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary disabled:opacity-45"
                >
                  <FolderInput className="h-3.5 w-3.5" />
                  <span>{t("profiles.dock.group")}</span>
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent side="top" align="center" sideOffset={8}>
                <DropdownMenuItem onSelect={() => onBatchMoveGroup(null)}>
                  {t("profileDrawer.fields.noGroup")}
                </DropdownMenuItem>
                {groups.length > 0 && <DropdownMenuSeparator />}
                {groups.map(({ group }) => (
                  <DropdownMenuItem
                    key={group.id}
                    onSelect={() => onBatchMoveGroup(group.id)}
                  >
                    <span
                      aria-hidden="true"
                      className="h-2 w-2 shrink-0 rounded-full"
                      style={{ backgroundColor: group.color || "var(--text-muted)" }}
                    />
                    <span className="truncate">{group.name}</span>
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  type="button"
                  data-testid="dock-batch-proxy"
                  disabled={busy}
                  className="cfm-press inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-[11.5px] font-medium text-text-secondary transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary disabled:opacity-45"
                >
                  <Globe className="h-3.5 w-3.5" />
                  <span>{t("profiles.dock.proxy")}</span>
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent
                side="top"
                align="center"
                sideOffset={8}
                className="max-h-[240px] overflow-y-auto"
              >
                <DropdownMenuItem onSelect={() => onBatchAssignProxy(null)}>
                  {t("profiles.directProxy")}
                </DropdownMenuItem>
                {proxies.length > 0 && <DropdownMenuSeparator />}
                {proxies.map((proxy) => (
                  <DropdownMenuItem
                    key={proxy.id}
                    onSelect={() => onBatchAssignProxy(proxy.id)}
                  >
                    <CountryFlag countryCode={proxy.last_country} />
                    <span className="max-w-[160px] truncate">
                      {proxy.name || `${proxy.host}:${proxy.port}`}
                    </span>
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>

            {onOpenBulkEdit && (
              <button
                type="button"
                data-testid="dock-bulk-edit"
                disabled={busy}
                onClick={onOpenBulkEdit}
                className={
                  "cfm-press inline-flex h-7 items-center gap-1.5 rounded-full " +
                  "px-2.5 text-[11.5px] font-medium text-text-secondary " +
                  "transition-colors hover:bg-[var(--tint-hover)] " +
                  "hover:text-text-primary disabled:opacity-45"
                }
              >
                <Layers className="h-3.5 w-3.5" />
                <span>{t("profiles.dock.bulkEdit")}</span>
              </button>
            )}

            {onOpenProxyDist && (
              <button
                type="button"
                data-testid="dock-distribute-proxies"
                disabled={busy}
                onClick={onOpenProxyDist}
                className={
                  "cfm-press inline-flex h-7 items-center gap-1.5 rounded-full " +
                  "px-2.5 text-[11.5px] font-medium text-text-secondary " +
                  "transition-colors hover:bg-[var(--tint-hover)] " +
                  "hover:text-text-primary disabled:opacity-45"
                }
              >
                <Shuffle className="h-3.5 w-3.5" />
                <span>{t("profiles.dock.distributeProxies")}</span>
              </button>
            )}

            <button
              type="button"
              data-testid="dock-batch-trash"
              disabled={busy || selectedIdleCount === 0}
              onClick={onBatchTrash}
              className="cfm-press inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-[11.5px] font-medium text-status-danger transition-colors hover:bg-status-danger-bg disabled:opacity-35"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>{t("profiles.dock.trash")}</span>
            </button>

            {onInvertSelection && (
              <button
                type="button"
                data-testid="dock-invert-selection"
                disabled={busy}
                onClick={onInvertSelection}
                className={
                  "cfm-press inline-flex h-7 items-center gap-1 rounded-full " +
                  "px-2 text-[11.5px] font-medium text-text-secondary " +
                  "transition-colors hover:bg-[var(--tint-hover)] " +
                  "hover:text-text-primary disabled:opacity-45"
                }
              >
                <ArrowLeftRight className="h-3 w-3" />
                <span>{t("profiles.dock.invert")}</span>
              </button>
            )}

            <button
              type="button"
              data-testid="dock-clear-selection"
              aria-label={t("common.clear")}
              onClick={onClearSelection}
              className="cfm-press inline-flex h-6 w-6 items-center justify-center rounded-full text-text-muted transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </m.div>
        )}
      </AnimatePresence>
    </div>
  );
}
