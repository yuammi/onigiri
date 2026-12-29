import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { StableLabel } from "@/components/ui/StableLabel";
import { notifyManager, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Globe, LayoutGrid, Lock, Monitor, Moon, Puzzle, Search, Settings, Sun, Trash2,
  type LucideIcon,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import brandMarkDarkUrl from "@/assets/onigiri-mark-layered-dark.svg";
import brandMarkLightUrl from "@/assets/onigiri-mark-layered-light.svg";
import { SimpleTooltip } from "@/components/ui";
import {
  api,
  type AppBootstrap,
  type AppBootstrapCounts,
  type BrandConfig,
  type VaultStatus,
} from "@/lib/api";
import { DEFAULT_BRAND } from "@/lib/brand";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import {
  closeCurrentWindow,
  isCurrentWindowMaximized,
  minimizeCurrentWindow,
  startDraggingCurrentWindow,
  subscribeWindowResized,
  toggleMaximizeCurrentWindow,
} from "@/lib/platform";
import { purgeDecryptedTotpCache } from "@/lib/queryClient";
import { queryKeys } from "@/lib/queryKeys";
import { formatShortcutLabel } from "@/lib/shortcuts";
import { nextThemePreference } from "@/lib/theme";
import { useUiStore, type NavView } from "@/stores/uiStore";

const BRAND_DRAG_THRESHOLD_PX = 4;

function isInteractiveElement(target: EventTarget | null, root: Element): boolean {
  if (!(target instanceof Element)) return false;
  if (!root.contains(target)) return true;
  return (
    target.closest(
      "button, a, [role='button'], input, select, textarea, [contenteditable='true']"
    ) !== null
  );
}

const PRIMARY_NAV_ITEMS: readonly {
  id: Exclude<NavView, "settings">;
  labelKey: string;
  icon: LucideIcon;
}[] = [
  { id: "profiles", labelKey: "nav.studioProfiles", icon: LayoutGrid },
  { id: "proxies", labelKey: "nav.studioProxies", icon: Globe },
  { id: "extensions", labelKey: "nav.studioExtensions", icon: Puzzle },
  { id: "trash", labelKey: "nav.trash", icon: Trash2 },
];

export interface WindowTitleBarProps {
  brand?: BrandConfig;
  counts?: AppBootstrapCounts;
  vaultStatus?: VaultStatus;
  onLockVault?: () => void;
  showNavigation?: boolean;
  showCommandTrigger?: boolean;
  className?: string;
}

/**
 * Studio frameless top bar (`52px` unlocked, `36px` locked/standby — explicit px so
 * `html { font-size: 12.5px; }` never compresses vertical breathing room around the capsule):
 * - Left: decoupled brand emblem + name (click jumps home to Profiles; drag moves the window)
 * - Center: floating frosted 4-item segmented navigation capsule (`32px` tall, `10px` air above & below)
 * - Right: compact `⌘K`/`Ctrl K` pill, theme toggle, conditional vault lock, Settings gear & native caption buttons
 * - Zero global green kernel dot (quiet by default; per-profile custom kernels display inline)
 * - Native `data-tauri-drag-region` on every non-interactive strip for zero-lag Windows/macOS/Linux dragging
 */
export function WindowTitleBar({
  brand = DEFAULT_BRAND,
  counts,
  vaultStatus,
  onLockVault,
  showNavigation = true,
  showCommandTrigger = true,
  className,
}: WindowTitleBarProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const activeNav = useUiStore((s) => s.activeNav);
  const navPill = useSelectionPill("nav", `nav-active-bar-${activeNav}`);
  const theme = useUiStore((s) => s.theme);
  const setActiveNav = useUiStore((s) => s.setActiveNav);
  const setSelectedGroupId = useUiStore((s) => s.setSelectedGroupId);
  const setTheme = useUiStore((s) => s.setTheme);
  const setCommandPaletteOpen = useUiStore((s) => s.setCommandPaletteOpen);
  const pushToast = useUiStore((s) => s.pushToast);

  const [maximized, setMaximized] = React.useState(false);

  const brandSuppressClickRef = React.useRef(false);
  const brandDragCleanupRef = React.useRef<(() => void) | null>(null);

  const persistThemeMutation = useMutation({
    scope: { id: "general-settings" },
    mutationKey: queryKeys.generalSettingsWrite,
    mutationFn: (next: typeof theme) => api.updateSettings({ theme: next }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
      return queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const handleCycleTheme = () => {
    const next = nextThemePreference(theme);
    setTheme(next, { animate: true });
    persistThemeMutation.mutate(next);
  };

  const lockVaultMutation = useMutation({
    mutationFn: () => api.lockVault(),
    onSuccess: (nextStatus) => {
      notifyManager.batch(() => {
        if (nextStatus) {
          queryClient.setQueryData(queryKeys.vaultStatus, nextStatus);
        }
        queryClient.setQueryData<AppBootstrap | undefined>(
          queryKeys.bootstrap,
          (prev) =>
            prev
              ? {
                  ...prev,
                  vault_status: nextStatus ?? {
                    ...prev.vault_status,
                    unlocked: false,
                  },
                }
              : prev
        );
        purgeDecryptedTotpCache(queryClient);
        void queryClient.invalidateQueries({ queryKey: queryKeys.vaultStatus });
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      });
      pushToast({ message: t("settings.vault.lockedToast"), tone: "default" });
      onLockVault?.();
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  React.useEffect(() => {
    return () => {
      brandDragCleanupRef.current?.();
      brandDragCleanupRef.current = null;
    };
  }, []);

  React.useEffect(() => {
    let active = true;
    const syncMaximized = () => {
      void isCurrentWindowMaximized().then((next) => {
        if (active) setMaximized(next);
      });
    };
    syncMaximized();
    const unlisten = subscribeWindowResized(syncMaximized);
    return () => {
      active = false;
      unlisten();
    };
  }, []);

  const handleToggleMaximize = () => {
    void toggleMaximizeCurrentWindow().then((next) => {
      if (next !== null) setMaximized(next);
    });
  };

  /** Allows dragging the window even if the user grabs the brand icon/title button. */
  const handleBrandPointerDown = (e: React.PointerEvent<HTMLButtonElement>) => {
    if (e.button !== 0) return;
    brandSuppressClickRef.current = false;
    brandDragCleanupRef.current?.();

    const startX = e.clientX;
    const startY = e.clientY;
    const pointerId = e.pointerId;

    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onEnd);
      window.removeEventListener("pointercancel", onEnd);
      brandDragCleanupRef.current = null;
    };

    const onMove = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      if ((ev.buttons & 1) === 0) {
        cleanup();
        return;
      }
      if (Math.hypot(ev.clientX - startX, ev.clientY - startY) >= BRAND_DRAG_THRESHOLD_PX) {
        brandSuppressClickRef.current = true;
        cleanup();
        void startDraggingCurrentWindow();
      }
    };

    const onEnd = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      cleanup();
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onEnd);
    window.addEventListener("pointercancel", onEnd);
    brandDragCleanupRef.current = cleanup;
  };

  const handleDoubleClick = (e: React.MouseEvent<HTMLElement>) => {
    if (isInteractiveElement(e.target, e.currentTarget)) return;
    handleToggleMaximize();
  };

  const themeIcon =
    theme === "dark" ? (
      <Moon className="h-[15px] w-[15px]" strokeWidth={1.85} />
    ) : theme === "light" ? (
      <Sun className="h-[15px] w-[15px]" strokeWidth={1.85} />
    ) : (
      <Monitor className="h-[15px] w-[15px]" strokeWidth={1.85} />
    );

  const themeLabel =
    theme === "dark"
      ? t("nav.themeDark")
      : theme === "light"
        ? t("nav.themeLight")
        : t("nav.themeSystem");

  const showLockButton =
    showNavigation &&
    vaultStatus?.mode === "master_password" &&
    vaultStatus.unlocked &&
    Boolean(onLockVault);

  const trashCount = counts?.trash_profiles ?? 0;
  const cmdShortcut = formatShortcutLabel("openPalette");
  const settingsShortcut = formatShortcutLabel("goSettings");

  return (
    <header
      data-testid="window-titlebar"
      data-tauri-drag-region
      onDoubleClick={handleDoubleClick}
      className={cn(
        "cfm-titlebar relative flex shrink-0 items-center justify-between bg-bg-canvas select-none",
        showNavigation ? "h-[52px] shadow-[inset_0_-1px_var(--border-hairline)]" : "h-[36px] pl-[12px]",
        className
      )}
    >
      {/* Left: Decoupled Brand Emblem + App Name (single-source from brand.toml) */}
      <div
        data-tauri-drag-region
        className="@container flex h-full min-w-[36px] flex-1 items-center pr-0.5 sm:pr-1 lg:pr-2"
      >
        {showNavigation ? (
          <button
            type="button"
            data-testid="brand-home-btn"
            aria-label={brand.app_name}
            onPointerDown={handleBrandPointerDown}
            onClick={() => {
              if (brandSuppressClickRef.current) {
                brandSuppressClickRef.current = false;
                return;
              }
              if (activeNav !== "profiles") {
                setActiveNav("profiles");
              } else {
                setSelectedGroupId(null);
              }
            }}
            className="cfm-press inline-flex min-w-0 items-center gap-2 rounded-[var(--radius-md)] px-1.5 py-1 text-left transition-colors hover:bg-[var(--tint-subtle)] ml-[clamp(0px,100%_-_92px,var(--page-gutter)_-_6px)]"
          >
            <img
              src={brandMarkLightUrl}
              alt=""
              aria-hidden="true"
              draggable={false}
              className="h-[22px] w-[22px] shrink-0 rounded-[var(--radius-sm)] object-contain dark:hidden"
            />
            <img
              src={brandMarkDarkUrl}
              alt=""
              aria-hidden="true"
              draggable={false}
              className="hidden h-[22px] w-[22px] shrink-0 rounded-[var(--radius-sm)] object-contain dark:block"
            />
            <span className="hidden truncate text-[15px] font-semibold tracking-[-0.015em] text-text-primary @[92px]:inline">
              {brand.app_name}
            </span>
          </button>
        ) : (
          <div
            data-tauri-drag-region
            className="flex min-w-0 items-center gap-2"
          >
            <img
              src={brandMarkLightUrl}
              alt=""
              aria-hidden="true"
              data-tauri-drag-region
              draggable={false}
              className="h-[18px] w-[18px] shrink-0 rounded-[4px] object-contain dark:hidden"
            />
            <img
              src={brandMarkDarkUrl}
              alt=""
              aria-hidden="true"
              data-tauri-drag-region
              draggable={false}
              className="hidden h-[18px] w-[18px] shrink-0 rounded-[4px] object-contain dark:block"
            />
            <span
              data-tauri-drag-region
              className="truncate text-[11.5px] font-medium tracking-[-0.01em] text-text-secondary"
            >
              {brand.app_name}
            </span>
          </div>
        )}
      </div>

      {/* Center: Studio Floating Frosted 4-Item Segmented Capsule (32px tall inside 52px bar = 10px air top/bottom) */}
      {showNavigation && (
        <nav
          aria-label="Primary navigation"
          data-testid="studio-nav-capsule"
          data-tauri-drag-region
          className="flex h-full shrink-0 items-center justify-center px-0.5 sm:px-1 lg:px-2"
        >
          <div className="inline-flex items-center cfm-segments cfm-floating-nav">
            {PRIMARY_NAV_ITEMS.map((item) => {
              const isActive = activeNav === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-nav={item.id}
                  title={t(item.labelKey)}
                  aria-current={isActive ? "page" : undefined}
                  onClick={() => {
                    if (item.id === "profiles") {
                      setSelectedGroupId(null);
                    }
                    setActiveNav(item.id);
                  }}
                  className={cn(
                    "relative inline-flex h-(--control-sm) shrink-0 items-center gap-1 rounded-full px-[7px] text-[11px] leading-none whitespace-nowrap transition-colors duration-120 sm:gap-1.5 sm:px-[9px] sm:text-[12px] md:px-[14px] md:text-[13px] lg:px-[18px] lg:text-[14px]",
                    isActive
                      ? "font-semibold text-text-primary"
                      : "font-medium text-text-secondary hover:text-text-primary"
                  )}
                >
                  {isActive && navPill}
                  <item.icon className="cfm-nav-icon relative z-10 hidden size-4" aria-hidden="true" />
                  <span className="@max-[560px]/titlebar:sr-only"><StableLabel>{t(item.labelKey)}</StableLabel></span>
                  {item.id === "trash" && trashCount > 0 && (
                    <span className="relative z-10 inline-flex h-[16px] min-w-[16px] items-center justify-center rounded-full bg-[var(--tint-hover)] px-1 font-mono text-[10px] font-medium tabular-nums text-text-muted">
                      {trashCount}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </nav>
      )}

      {/* Right: Quiet Utility Controls + Native-Proportioned Window Caption Controls */}
      <div
        data-tauri-drag-region
        className="flex h-full min-w-max flex-1 items-center justify-end gap-0.5 pl-0.5 sm:gap-1 sm:pl-1 lg:pl-2"
      >
        {showNavigation && (
          <div
            data-tauri-drag-region
            className="cfm-window-tools mr-0.5 flex h-full shrink-0 items-center gap-0.5 lg:mr-1 lg:gap-1"
          >
            {showCommandTrigger && (
              <SimpleTooltip
                content={`${t("commandPalette.title")} (${cmdShortcut})`}
                side="bottom"
              >
                <button
                  type="button"
                  data-testid="titlebar-command-trigger"
                  aria-label={t("commandPalette.title")}
                  onClick={() => setCommandPaletteOpen(true)}
                  className="cfm-press inline-flex h-[28px] w-[28px] items-center justify-center gap-1.5 rounded-full text-[11.5px] text-text-secondary transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary sm:h-[30px] sm:w-[30px] lg:w-auto lg:px-1.5"
                >
                  <Search className="h-3.5 w-3.5 shrink-0" strokeWidth={1.85} />
                  <kbd className="hidden font-mono text-[10px] tracking-tight lg:inline">
                    {cmdShortcut}
                  </kbd>
                </button>
              </SimpleTooltip>
            )}

            <SimpleTooltip
              content={`${t("nav.theme")}: ${themeLabel}`}
              side="bottom"
            >
              <button
                type="button"
                data-testid="theme-toggle-btn"
                aria-label={`${t("nav.theme")}: ${themeLabel}`}
                onClick={handleCycleTheme}
                className="cfm-press inline-flex h-[28px] w-[28px] items-center justify-center rounded-full text-text-secondary transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary sm:h-[30px] sm:w-[30px]"
              >
                {themeIcon}
              </button>
            </SimpleTooltip>

            {showLockButton && (
              <SimpleTooltip content={t("nav.lockVault")} side="bottom">
                <button
                  type="button"
                  data-testid="lock-vault-btn"
                  aria-label={t("nav.lockVault")}
                  disabled={lockVaultMutation.isPending}
                  onClick={() => lockVaultMutation.mutate()}
                  className="cfm-press inline-flex h-[28px] w-[28px] items-center justify-center rounded-full text-text-secondary transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary disabled:opacity-45 sm:h-[30px] sm:w-[30px]"
                >
                  <Lock className="h-[15px] w-[15px]" strokeWidth={1.85} />
                </button>
              </SimpleTooltip>
            )}

            <SimpleTooltip
              content={`${t("nav.settings")} (${settingsShortcut})`}
              side="bottom"
            >
              <button
                type="button"
                data-nav="settings"
                data-testid="titlebar-settings-btn"
                aria-label={t("nav.settings")}
                aria-current={activeNav === "settings" ? "page" : undefined}
                onClick={() => setActiveNav("settings")}
                className={cn(
                  "cfm-press relative inline-flex h-[28px] w-[28px] items-center justify-center rounded-full transition-colors sm:h-[30px] sm:w-[30px]",
                  activeNav === "settings"
                    ? "cfm-pill-lifted text-text-primary"
                    : "text-text-secondary hover:bg-[var(--tint-hover)] hover:text-text-primary"
                )}
              >
                {activeNav === "settings" && (
                  <span
                    aria-hidden="true"
                    data-testid="nav-active-bar-settings"
                    className="sr-only"
                  />
                )}
                <Settings className="h-[15px] w-[15px]" strokeWidth={1.85} />
                <span className="sr-only">{t("nav.settings")}</span>
              </button>
            </SimpleTooltip>

            <span
              aria-hidden="true"
              data-tauri-drag-region
              className="h-full w-2 lg:w-3"
            />
          </div>
        )}

        {/* Window caption buttons */}
        <div className="cfm-window-controls flex h-full shrink-0 items-stretch">
          <button
            type="button"
            data-testid="window-minimize-btn"
            aria-label={t("common.minimize")}
            onClick={() => void minimizeCurrentWindow()}
            className="inline-flex h-full w-[36px] items-center justify-center text-text-muted transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary focus-visible:z-10 focus-visible:-outline-offset-2 sm:w-[40px]"
          >
            <svg
              aria-hidden="true"
              width="10"
              height="10"
              viewBox="0 0 10 10"
              fill="none"
            >
              <line
                x1="1"
                y1="5.5"
                x2="9"
                y2="5.5"
                stroke="currentColor"
                strokeWidth="1.2"
                strokeLinecap="round"
              />
            </svg>
          </button>

          <button
            type="button"
            data-testid="window-maximize-btn"
            aria-label={maximized ? t("common.restore") : t("common.maximize")}
            onClick={handleToggleMaximize}
            className="inline-flex h-full w-[36px] items-center justify-center text-text-muted transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary focus-visible:z-10 focus-visible:-outline-offset-2 sm:w-[40px]"
          >
            {maximized ? (
              <svg
                aria-hidden="true"
                width="10"
                height="10"
                viewBox="0 0 10 10"
                fill="none"
              >
                <path
                  d="M3 3V1.8C3 1.4 3.3 1 3.8 1H8.2C8.6 1 9 1.4 9 1.8V6.2C9 6.6 8.6 7 8.2 7H7"
                  stroke="currentColor"
                  strokeWidth="1.15"
                />
                <rect
                  x="1"
                  y="3"
                  width="6"
                  height="6"
                  rx="0.9"
                  stroke="currentColor"
                  strokeWidth="1.15"
                />
              </svg>
            ) : (
              <svg
                aria-hidden="true"
                width="10"
                height="10"
                viewBox="0 0 10 10"
                fill="none"
              >
                <rect
                  x="1.5"
                  y="1.5"
                  width="7"
                  height="7"
                  rx="1"
                  stroke="currentColor"
                  strokeWidth="1.15"
                />
              </svg>
            )}
          </button>

          <button
            type="button"
            data-testid="window-close-btn"
            aria-label={t("common.close")}
            onClick={() => void closeCurrentWindow()}
            className="inline-flex h-full w-[36px] items-center justify-center text-text-muted transition-colors hover:bg-[#E81123] hover:text-white focus-visible:z-10 focus-visible:-outline-offset-2 sm:w-[40px]"
          >
            <svg
              aria-hidden="true"
              width="10"
              height="10"
              viewBox="0 0 10 10"
              fill="none"
            >
              <path
                d="M2 2L8 8M8 2L2 8"
                stroke="currentColor"
                strokeWidth="1.2"
                strokeLinecap="round"
              />
            </svg>
          </button>
        </div>
      </div>
    </header>
  );
}
