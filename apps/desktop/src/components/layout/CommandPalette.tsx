import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  CornerDownLeft,
  Download,
  Globe,
  Keyboard,
  Layers,
  LayoutGrid,
  Lock,
  Monitor,
  Moon,
  Palette,
  Play,
  Plus,
  Puzzle,
  RotateCcw,
  Search,
  Settings,
  Square,
  Sun,
  Trash2,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui";
import { api, type AppTheme, type VaultStatus } from "@/lib/api";
import { cn } from "@/lib/cn";
import {
  canForceIgnoreError,
  formatAppError,
  isPreflightError,
  isVaultLockedError,
  normalizeToCfmAppError,
} from "@/lib/errors";
import { resolveMissingKernelContext } from "@/lib/kernelReleases";
import { queryKeys } from "@/lib/queryKeys";
import { formatShortcutLabel } from "@/lib/shortcuts";
import {
  DEFAULT_DARK_PALETTE,
  DEFAULT_LIGHT_PALETTE,
  THEME_PRESETS,
  type ThemePresetId,
} from "@/lib/theme";
import { DEFAULT_UI_SCALE } from "@/lib/uiScale";
import { useUiStore } from "@/stores/uiStore";

interface PaletteItem {
  id: string;
  group: "profiles" | "actions" | "navigation" | "themes";
  label: string;
  hint?: string;
  keywords: string;
  icon: React.ReactNode;
  active?: boolean;
  swatch?: { bg: string; fg: string; accent: string };
  run: () => void;
}

export interface CommandPaletteProps {
  vaultStatus?: VaultStatus;
  onLockVault?: () => void;
}

export function CommandPalette({
  vaultStatus,
  onLockVault,
}: CommandPaletteProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const open = useUiStore((s) => s.commandPaletteOpen);
  const setOpen = useUiStore((s) => s.setCommandPaletteOpen);
  const theme = useUiStore((s) => s.theme);
  const themePreset = useUiStore((s) => s.themePreset);
  const liveStatuses = useUiStore((s) => s.liveStatuses);
  const setActiveNav = useUiStore((s) => s.setActiveNav);
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);
  const openQuickCreateModal = useUiStore((s) => s.openQuickCreateModal);
  const openImportModal = useUiStore((s) => s.openImportModal);
  const openLaunchPreflight = useUiStore((s) => s.openLaunchPreflight);
  const openMissingKernelPrompt = useUiStore((s) => s.openMissingKernelPrompt);
  const profilesViewMode = useUiStore((s) => s.profilesViewMode);
  const setProfilesViewMode = useUiStore((s) => s.setProfilesViewMode);
  const setShortcutsDialogOpen = useUiStore((s) => s.setShortcutsDialogOpen);
  const setTheme = useUiStore((s) => s.setTheme);
  const setThemePreset = useUiStore((s) => s.setThemePreset);
  const setUiScale = useUiStore((s) => s.setUiScale);
  const setProfileLiveStatus = useUiStore((s) => s.setProfileLiveStatus);
  const pushToast = useUiStore((s) => s.pushToast);

  const [query, setQuery] = React.useState("");
  const [selectedIndex, setSelectedIndex] = React.useState(0);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const listRef = React.useRef<HTMLDivElement | null>(null);

  const profilesQuery = useQuery({
    queryKey: queryKeys.profiles({}),
    queryFn: () => api.listProfiles({}),
    enabled: open,
    retry: false,
  });

  React.useEffect(() => {
    if (open) {
      setQuery("");
      setSelectedIndex(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const close = React.useCallback(() => setOpen(false), [setOpen]);

  const persistThemeMode = React.useCallback(
    (next: AppTheme) => {
      setTheme(next, { animate: true });
      void api
        .updateSettings({ theme: next })
        .then(() => {
          void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
          void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        })
        .catch(() => {});
    },
    [queryClient, setTheme]
  );

  const applyPreset = React.useCallback(
    (presetId: ThemePresetId, mode: "light" | "dark") => {
      setThemePreset(presetId, { animate: true });
      void api
        .updateSettings({ theme: mode })
        .then(() => {
          void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
          void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        })
        .catch(() => {});
    },
    [queryClient, setThemePreset]
  );

  const items = React.useMemo<PaletteItem[]>(() => {
    const out: PaletteItem[] = [];

    // 1. Profiles (quick launch / stop)
    for (const item of profilesQuery.data ?? []) {
      const id = item.id;
      const profileName = item.name;
      const engineKind = item.engine_kind ?? "camoufox";
      // The palette only offers launch/stop, neither is available for a foreign lease.
      if (item.runtime_status === "external_running") continue;
      const status = liveStatuses[id] ?? item.runtime_status;
      if (status === "external_running") continue;
      const isRunning = status === "running";
      const isBusy =
        status === "checking_proxy" ||
        status === "starting" ||
        status === "stopping";
      out.push({
        id: `profile-${id}`,
        group: "profiles",
        label: profileName,
        hint: isRunning ? t("profiles.actions.stop") : t("profiles.actions.open"),
        keywords: `${profileName} ${item.primary_email ?? ""} ${item.device_label ?? ""}`.toLowerCase(),
        icon: isRunning ? (
          <Square className="h-3.5 w-3.5 fill-current text-status-danger" />
        ) : (
          <Play className="h-3.5 w-3.5 fill-current text-text-secondary" />
        ),
        run: () => {
          close();
          if (isBusy) return;
          if (isRunning) {
            setProfileLiveStatus(id, "stopping");
            void api
              .stopProfile(id)
              .then(() => {
                setProfileLiveStatus(id, "idle");
                void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
                void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
                void queryClient.invalidateQueries({
                  queryKey: queryKeys.runningProfileIds,
                });
              })
              .catch((err) => {
                setProfileLiveStatus(id, "running");
                void queryClient.invalidateQueries({
                  queryKey: queryKeys.runningProfileIds,
                });
                pushToast({ message: formatAppError(t, err), tone: "danger" });
              });
          } else {
            const previousStatus = status === "crashed" ? "crashed" : "idle";
            setProfileLiveStatus(id, "starting");
            void api
              .launchProfile(id)
              .then(() => {
                setProfileLiveStatus(id, "running");
                void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
                void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
                void queryClient.invalidateQueries({
                  queryKey: queryKeys.runningProfileIds,
                });
              })
              .catch((err) => {
                setProfileLiveStatus(id, previousStatus);
                const appErr = normalizeToCfmAppError(err);
                const missing = resolveMissingKernelContext(appErr, engineKind);
                if (missing) {
                  openMissingKernelPrompt({
                    ...missing,
                    profileId: id,
                    profileName,
                  });
                } else if (isPreflightError(appErr)) {
                  setActiveNav("profiles");
                  openLaunchPreflight({
                    profileId: id,
                    profileName,
                    error: appErr,
                    canForceIgnore: canForceIgnoreError(appErr),
                  });
                } else if (isVaultLockedError(appErr)) {
                  void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
                  void queryClient.invalidateQueries({ queryKey: queryKeys.vaultStatus });
                  pushToast({ message: formatAppError(t, appErr), tone: "warning" });
                } else {
                  pushToast({ message: formatAppError(t, appErr), tone: "danger" });
                }
              });
          }
        },
      });
    }

    // 2. Quick Actions
    out.push(
      {
        id: "action-new-profile",
        group: "actions",
        label: t("profiles.newProfile"),
        hint: t("quickCreate.title"),
        keywords: "new create profile 新建 配置",
        icon: <Plus className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setActiveNav("profiles");
          openQuickCreateModal();
        },
      },
      {
        id: "action-import",
        group: "actions",
        label: t("profiles.importArchive"),
        keywords: "import onp archive 导入 归档",
        icon: <Download className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setActiveNav("profiles");
          openImportModal();
        },
      },
      {
        id: "action-check-proxies",
        group: "actions",
        label: t("statusBar.checkAllProxies"),
        keywords: "proxy check all latency geoip 检测 代理 测速",
        icon: <Activity className="h-3.5 w-3.5" />,
        run: () => {
          close();
          void api
            .checkAllProxies()
            .then(() => {
              void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
              void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
              pushToast({ message: t("proxies.checkedToast"), tone: "success" });
            })
            .catch((err) => {
              pushToast({ message: formatAppError(t, err), tone: "danger" });
            });
        },
      },
      {
        id: "action-toggle-layout",
        group: "actions",
        label: t("commandPalette.toggleLayout"),
        hint:
          profilesViewMode === "grid"
            ? t("profiles.viewMode.list")
            : t("profiles.viewMode.grid"),
        keywords: "layout grid list cards view 视图 卡片 清单 网格 列表",
        icon: <LayoutGrid className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setProfilesViewMode(profilesViewMode === "grid" ? "list" : "grid");
        },
      },
      {
        id: "action-shortcuts",
        group: "actions",
        label: t("commandPalette.openShortcuts"),
        hint: formatShortcutLabel("openShortcuts"),
        keywords: "shortcuts keyboard hotkeys keys help 快捷键 键盘",
        icon: <Keyboard className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setShortcutsDialogOpen(true);
        },
      },
      {
        id: "action-reset-zoom",
        group: "actions",
        label: t("commandPalette.resetZoom"),
        hint: formatShortcutLabel("zoomReset"),
        keywords: "zoom scale dpi reset 缩放 重置",
        icon: <RotateCcw className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setUiScale(DEFAULT_UI_SCALE);
        },
      }
    );

    if (vaultStatus?.mode === "master_password" && vaultStatus.unlocked) {
      out.push({
        id: "action-lock-vault",
        group: "actions",
        label: t("nav.lockVault"),
        keywords: "lock vault password security 锁定 保险库",
        icon: <Lock className="h-3.5 w-3.5" />,
        run: () => {
          close();
          void api
            .lockVault()
            .then(() => {
              onLockVault?.();
            })
            .catch((err) => {
              pushToast({ message: formatAppError(t, err), tone: "danger" });
            });
        },
      });
    }

    // 3. Navigation
    out.push(
      {
        id: "nav-profiles",
        group: "navigation",
        label: t("nav.profiles"),
        keywords: "profiles home 配置 首页",
        icon: <Layers className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setActiveNav("profiles");
        },
      },
      {
        id: "nav-proxies",
        group: "navigation",
        label: t("nav.proxies"),
        keywords: "proxies network 代理 网络",
        icon: <Globe className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setActiveNav("proxies");
        },
      },
      {
        id: "nav-extensions",
        group: "navigation",
        label: t("nav.extensions"),
        keywords: "extensions addons xpi 扩展 插件",
        icon: <Puzzle className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setActiveNav("extensions");
        },
      },
      {
        id: "nav-trash",
        group: "navigation",
        label: t("nav.trash"),
        keywords: "trash recycle bin 回收站",
        icon: <Trash2 className="h-3.5 w-3.5" />,
        run: () => {
          close();
          setActiveNav("trash");
        },
      },
      {
        id: "nav-settings-general",
        group: "navigation",
        label: `${t("nav.settings")} · ${t("settings.sections.general")}`,
        keywords: "settings theme language appearance 设置 常规 外观 主题",
        icon: <Settings className="h-3.5 w-3.5" />,
        run: () => {
          close();
          openSettingsSection("general");
        },
      },
      {
        id: "nav-settings-kernels",
        group: "navigation",
        label: `${t("nav.settings")} · ${t("settings.sections.kernels")}`,
        keywords: "settings kernel camoucat camoufox download 设置 内核 下载",
        icon: <Settings className="h-3.5 w-3.5" />,
        run: () => {
          close();
          openSettingsSection("kernels");
        },
      },
      {
        id: "nav-settings-network",
        group: "navigation",
        label: `${t("nav.settings")} · ${t("settings.sections.network")}`,
        keywords: "settings network geoip mmdb 设置 网络",
        icon: <Settings className="h-3.5 w-3.5" />,
        run: () => {
          close();
          openSettingsSection("network");
        },
      },
      {
        id: "nav-settings-vault",
        group: "navigation",
        label: `${t("nav.settings")} · ${t("settings.sections.vault")}`,
        keywords: "settings vault master password 设置 保险库 安全",
        icon: <Settings className="h-3.5 w-3.5" />,
        run: () => {
          close();
          openSettingsSection("vault");
        },
      },
      {
        id: "nav-settings-backups",
        group: "navigation",
        label: `${t("nav.settings")} · ${t("settings.sections.backups")}`,
        keywords: "settings backup sqlite 设置 备份",
        icon: <Settings className="h-3.5 w-3.5" />,
        run: () => {
          close();
          openSettingsSection("backups");
        },
      }
    );

    // 4. Themes
    out.push(
      {
        id: "theme-light",
        group: "themes",
        label: `${t("settings.general.theme")}: ${t("nav.themeLight")}`,
        keywords: "theme light default white 主题 浅色 默认",
        icon: <Sun className="h-3.5 w-3.5" />,
        active: themePreset === "default" && theme === "light",
        swatch: {
          bg: DEFAULT_LIGHT_PALETTE.bgCanvas,
          fg: DEFAULT_LIGHT_PALETTE.textPrimary,
          accent: DEFAULT_LIGHT_PALETTE.ctaBg,
        },
        run: () => {
          close();
          persistThemeMode("light");
        },
      },
      {
        id: "theme-dark",
        group: "themes",
        label: `${t("settings.general.theme")}: ${t("nav.themeDark")}`,
        keywords: "theme dark default obsidian 主题 深色 默认",
        icon: <Moon className="h-3.5 w-3.5" />,
        active: themePreset === "default" && theme === "dark",
        swatch: {
          bg: DEFAULT_DARK_PALETTE.bgCanvas,
          fg: DEFAULT_DARK_PALETTE.textPrimary,
          accent: DEFAULT_DARK_PALETTE.ctaBg,
        },
        run: () => {
          close();
          persistThemeMode("dark");
        },
      },
      {
        id: "theme-system",
        group: "themes",
        label: `${t("settings.general.theme")}: ${t("nav.themeSystem")}`,
        keywords: "theme system auto 主题 跟随系统",
        icon: <Monitor className="h-3.5 w-3.5" />,
        active: themePreset === "default" && theme === "system",
        run: () => {
          close();
          persistThemeMode("system");
        },
      }
    );

    for (const preset of THEME_PRESETS) {
      out.push({
        id: `theme-preset-${preset.id}`,
        group: "themes",
        label: preset.name,
        hint: preset.mode === "dark" ? t("nav.themeDark") : t("nav.themeLight"),
        keywords: `theme preset ${preset.name} ${preset.id} ${preset.mode} 主题 配色`.toLowerCase(),
        icon: <Palette className="h-3.5 w-3.5" />,
        active: themePreset === preset.id,
        swatch: {
          bg: preset.palette.bgCanvas,
          fg: preset.palette.textPrimary,
          accent: preset.palette.ctaBg,
        },
        run: () => {
          close();
          applyPreset(preset.id, preset.mode);
        },
      });
    }

    return out;
  }, [
    applyPreset,
    close,
    liveStatuses,
    onLockVault,
    openImportModal,
    openLaunchPreflight,
    openMissingKernelPrompt,
    openQuickCreateModal,
    openSettingsSection,
    persistThemeMode,
    profilesQuery.data,
    pushToast,
    queryClient,
    setActiveNav,
    setProfileLiveStatus,
    setUiScale,
    t,
    theme,
    themePreset,
    profilesViewMode,
    setProfilesViewMode,
    setShortcutsDialogOpen,
    vaultStatus?.mode,
    vaultStatus?.unlocked,
  ]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      // Keep default palette crisp: top profiles + actions + navigation + themes
      return items.filter(
        (it) => it.group !== "themes" || it.active || it.id === "theme-light" || it.id === "theme-dark"
      );
    }
    const tokens = q.split(/\s+/).filter(Boolean);
    return items.filter((item) => {
      const hay = `${item.label.toLowerCase()} ${item.keywords}`;
      return tokens.every((tok) => hay.includes(tok));
    });
  }, [items, query]);

  React.useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  React.useEffect(() => {
    const activeEl = listRef.current?.querySelector<HTMLElement>(
      `[data-palette-index="${selectedIndex}"]`
    );
    activeEl?.scrollIntoView({ block: "nearest" });
  }, [selectedIndex]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.nativeEvent.isComposing || e.keyCode === 229) {
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setSelectedIndex((idx) => (filtered.length === 0 ? 0 : (idx + 1) % filtered.length));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSelectedIndex((idx) =>
        filtered.length === 0 ? 0 : (idx - 1 + filtered.length) % filtered.length
      );
    } else if (e.key === "Enter") {
      e.preventDefault();
      filtered[selectedIndex]?.run();
    }
  };

  const groupOrder: Array<PaletteItem["group"]> = [
    "profiles",
    "actions",
    "navigation",
    "themes",
  ];

  const groupLabels: Record<PaletteItem["group"], string> = {
    profiles: t("commandPalette.groups.profiles"),
    actions: t("commandPalette.groups.actions"),
    navigation: t("commandPalette.groups.navigation"),
    themes: t("commandPalette.groups.themes"),
  };

  let runningFlatIdx = 0;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent
        aria-describedby={undefined}
        showCloseButton={false}
        topAnchored
        data-testid="command-palette"
        className="max-w-[500px] overflow-hidden p-0"
      >
        <DialogTitle className="sr-only">{t("commandPalette.title")}</DialogTitle>

        {/* Search input */}
        <div className="flex shrink-0 items-center gap-2.5 px-3.5 py-2.5">
          <Search className="h-4 w-4 shrink-0 text-text-muted" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={t("commandPalette.placeholder")}
            aria-label={t("commandPalette.placeholder")}
            data-testid="command-palette-input"
            className="flex-1 bg-transparent text-[13px] text-text-primary placeholder:text-text-muted focus:outline-none focus-visible:outline-none focus-visible:shadow-none"
          />
          <kbd className="rounded-[4px] bg-[var(--tint-hover)] px-1.5 py-0.5 font-mono text-[10px] text-text-muted">
            Esc
          </kbd>
        </div>

        {/* Results */}
        <div
          ref={listRef}
          className="min-h-0 flex-1 max-h-[340px] overflow-y-auto p-1.5"
          role="listbox"
        >
          {filtered.length === 0 ? (
            <div className="px-4 py-10 text-center text-[12px] text-text-muted">
              {t("commandPalette.empty")}
            </div>
          ) : (
            groupOrder.map((group) => {
              const groupItems = filtered.filter((it) => it.group === group);
              if (groupItems.length === 0) return null;
              return (
                <div key={group} className="mb-1.5 last:mb-0">
                  <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-[0.06em] text-text-muted">
                    {groupLabels[group]}
                  </div>
                  {groupItems.map((item) => {
                    const flatIdx = runningFlatIdx;
                    runningFlatIdx += 1;
                    const isSelected = flatIdx === selectedIndex;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        role="option"
                        aria-selected={isSelected}
                        data-palette-index={flatIdx}
                        onMouseEnter={() => setSelectedIndex(flatIdx)}
                        onClick={item.run}
                        className={cn(
                          "flex w-full items-center justify-between gap-2.5 rounded-[var(--radius-sm)] px-2.5 py-2 text-left text-[12.5px] transition-colors",
                          isSelected
                            ? "bg-[var(--tint-hover)] text-text-primary"
                            : "text-text-secondary hover:text-text-primary"
                        )}
                      >
                        <span className="flex min-w-0 items-center gap-2.5">
                          <span className="flex h-5 w-5 shrink-0 items-center justify-center text-text-muted">
                            {item.swatch ? (
                              <span
                                aria-hidden="true"
                                className="inline-flex h-4 w-4 overflow-hidden rounded-full ring-1 ring-border-strong"
                                style={{ backgroundColor: item.swatch.bg }}
                              >
                                <span
                                  className="ml-auto h-full w-1/2"
                                  style={{ backgroundColor: item.swatch.accent }}
                                />
                              </span>
                            ) : (
                              item.icon
                            )}
                          </span>
                          <span className="truncate font-medium">{item.label}</span>
                        </span>
                        <span className="flex shrink-0 items-center gap-1.5 text-[11px] text-text-muted">
                          {item.active && (
                            <span className="h-1.5 w-1.5 rounded-full bg-status-ok" />
                          )}
                          {item.hint && <span>{item.hint}</span>}
                          {isSelected && <CornerDownLeft className="h-3 w-3 opacity-70" />}
                        </span>
                      </button>
                    );
                  })}
                </div>
              );
            })
          )}
        </div>

        {/* Subtle footer hint */}
        <div className="flex shrink-0 items-center justify-between px-3.5 py-2.5 text-[10.5px] text-text-muted">
          <span>{t("commandPalette.footerHint")}</span>
          <span className="font-mono">↑↓ · Enter</span>
        </div>
      </DialogContent>
    </Dialog>
  );
}
