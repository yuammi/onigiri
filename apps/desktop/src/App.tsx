import * as React from "react";
import { notifyManager, useIsMutating, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  AppShell,
  CommandPalette,
  ManagerExitGuardDialog,
  MissingKernelDialog,
  ShortcutsDialog,
  UnlockGate,
} from "@/components/layout";
import { Button, ToastViewport } from "@/components/ui";
import { ExtensionsView } from "@/features/extensions";
import { ProfilesView } from "@/features/profiles";
import { ProxiesView } from "@/features/proxies";
import { RecoveryButton } from "@/features/recovery/RecoveryButton";
import { SettingsView } from "@/features/settings";
import { TrashView } from "@/features/trash";
import { changeAppLanguage } from "@/i18n";
import { api, type AppBootstrap, type VaultStatus } from "@/lib/api";
import { mayExitApp } from "@/lib/beforeAppExit";
import { DEFAULT_BRAND } from "@/lib/brand";
import { formatAppError, normalizeToCfmAppError } from "@/lib/errors";
import { CFM_EVENTS, subscribeAllAppEvents } from "@/lib/events";
import { isTauriInvokeAvailable } from "@/lib/platform";
import { purgeDecryptedTotpCache } from "@/lib/queryClient";
import { queryKeys } from "@/lib/queryKeys";
import {
  isEditableEventTarget,
  matchesShortcut,
  SHORTCUTS,
} from "@/lib/shortcuts";
import { applyThemeToDocument, subscribeSystemTheme } from "@/lib/theme";
import { DEFAULT_UI_SCALE, stepUiScale } from "@/lib/uiScale";
import { useUiStore } from "@/stores/uiStore";

export function App() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const activeNav = useUiStore((s) => s.activeNav);
  const theme = useUiStore((s) => s.theme);
  const liveStatuses = useUiStore((s) => s.liveStatuses);
  const setTheme = useUiStore((s) => s.setTheme);
  const setUiScale = useUiStore((s) => s.setUiScale);
  const toggleCommandPalette = useUiStore((s) => s.toggleCommandPalette);
  const setExitGuard = useUiStore((s) => s.setExitGuard);
  const checkingClose = React.useRef(false);
  const setKernelDownload = useUiStore((s) => s.setKernelDownload);
  const updateProxyBatchCheck = useUiStore((s) => s.updateProxyBatchCheck);
  const clearProxyBatchCheck = useUiStore((s) => s.clearProxyBatchCheck);
  const setProfileLiveStatus = useUiStore((s) => s.setProfileLiveStatus);
  const syncRunningProfileIds = useUiStore((s) => s.syncRunningProfileIds);
  const setCrashedProfile = useUiStore((s) => s.setCrashedProfile);
  const pushToast = useUiStore((s) => s.pushToast);

  const tauriReady = isTauriInvokeAvailable();

  const bootstrapQuery = useQuery({
    queryKey: queryKeys.bootstrap,
    queryFn: () => api.getAppBootstrap(),
    enabled: tauriReady,
    retry: false,
  });

  const bootstrap = bootstrapQuery.data;
  const brand = bootstrap?.brand ?? DEFAULT_BRAND;
  const vaultStatus = bootstrap?.vault_status;
  const isVaultLocked =
    vaultStatus?.mode === "master_password" && !vaultStatus.unlocked;
  const isVaultExplicitlyLocked = vaultStatus?.unlocked === false;

  const groupsQuery = useQuery({
    queryKey: queryKeys.groups,
    queryFn: () => api.listGroups(),
    enabled: tauriReady && Boolean(bootstrap) && !isVaultLocked,
    retry: false,
  });

  const runningIdsQuery = useQuery({
    queryKey: queryKeys.runningProfileIds,
    queryFn: () => api.getRunningProfileIds(),
    enabled: tauriReady && Boolean(bootstrap) && !isVaultLocked,
    retry: false,
  });

  // Observe the unfiltered list already populated by ProfilesView. Only a detached
  // browser lacks local exit events, so poll only while one is present and unlocked.
  const profileSnapshot = useQuery({
    queryKey: queryKeys.profiles(null),
    queryFn: () => api.listProfiles(null),
    enabled: (query) =>
      tauriReady && Boolean(bootstrap) && !isVaultLocked &&
      Boolean(query.state.data?.some((row) => row.runtime_status === "external_running")),
    refetchInterval: 5000,
    retry: false,
  });

  const externalIds = React.useRef(new Set<string>());
  React.useEffect(() => {
    if (!profileSnapshot.data || isVaultLocked) return;
    const current = new Set(profileSnapshot.data
      .filter((row) => row.runtime_status === "external_running")
      .map((row) => row.id));
    const ended = [...externalIds.current].filter((id) => !current.has(id));
    externalIds.current = current;
    if (!ended.length) return;
    // The unfiltered list is fresh. Update any filtered view, palette and open editor too.
    void queryClient.invalidateQueries({
      queryKey: queryKeys.profilesAll,
      predicate: (query) => query.queryKey.length > 1,
    });
    for (const id of ended) {
      void queryClient.invalidateQueries({ queryKey: queryKeys.profileDetail(id) });
    }
    void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
  }, [profileSnapshot.data, isVaultLocked, queryClient]);

  const bootstrapTheme = bootstrap?.settings.theme;
  const bootstrapLanguage = bootstrap?.settings.language;
  const bootstrapBrandName = bootstrap?.brand.app_name;

  // Ensure zero decrypted TOTP cache entries survive after UnlockGate unmounts ProfilesView
  // or after vaultStatus.unlocked transitions to false in any vault mode
  // (closes the TanStack Query v5 notifyManager/useBaseQuery window where a still-mounted
  // observer's render or passive setOptions effect rebuilds ["profileTotp", ...] in QueryCache).
  React.useLayoutEffect(() => {
    if (!isVaultExplicitlyLocked) return;
    useUiStore.setState({ launchIssues: {} });
    purgeDecryptedTotpCache(queryClient);
  }, [isVaultExplicitlyLocked, queryClient]);

  React.useEffect(() => {
    if (!isVaultExplicitlyLocked) return;
    purgeDecryptedTotpCache(queryClient);
  }, [isVaultExplicitlyLocked, queryClient]);

  // Serialized writes return full snapshots. Ignore older snapshots while
  // later choices are queued, then reconcile once with the persisted mode.
  const savingSettings = useIsMutating({ mutationKey: queryKeys.generalSettingsWrite }) > 0;
  React.useEffect(() => {
    if (!bootstrapTheme || savingSettings || bootstrapTheme === useUiStore.getState().theme) return;
    setTheme(bootstrapTheme, { resetPreset: false });
  }, [bootstrapTheme, savingSettings, setTheme]);

  // Sync persisted language from backend bootstrap only when settings.language changes.
  React.useEffect(() => {
    if (!bootstrapLanguage) return;
    void changeAppLanguage(bootstrapLanguage);
  }, [bootstrapLanguage]);

  // Keep document title synchronized with brand configuration.
  React.useEffect(() => {
    if (!bootstrapBrandName || typeof document === "undefined") return;
    document.title = bootstrapBrandName;
  }, [bootstrapBrandName]);

  // Keep OS theme live when preference is "system".
  React.useEffect(() => {
    if (theme !== "system") return;
    return subscribeSystemTheme(() => {
      applyThemeToDocument("system");
    });
  }, [theme]);

  // Sync initial running profile IDs into live status map.
  React.useEffect(() => {
    if (runningIdsQuery.data) {
      syncRunningProfileIds(runningIdsQuery.data);
    }
  }, [runningIdsQuery.data, syncRunningProfileIds]);

  // Suppress default browser right-click context menu on non-editable surfaces
  // so Radix native ContextMenus feel like a true desktop application.
  React.useEffect(() => {
    const handleContextMenu = (event: MouseEvent) => {
      if (isEditableEventTarget(event.target)) return;
      if (event.defaultPrevented) return;
      event.preventDefault();
    };
    window.addEventListener("contextmenu", handleContextMenu);
    return () => window.removeEventListener("contextmenu", handleContextMenu);
  }, []);

  // Single-source global desktop shortcuts (strictly gated on vault unlocked per L-020).
  React.useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      for (const def of SHORTCUTS) {
        if (!def.global || !matchesShortcut(event, def)) continue;

        const editable = isEditableEventTarget(event.target);

        if (def.id === "zoomIn") {
          event.preventDefault();
          setUiScale(stepUiScale(useUiStore.getState().uiScale, "in"));
          return;
        }
        if (def.id === "zoomOut") {
          event.preventDefault();
          setUiScale(stepUiScale(useUiStore.getState().uiScale, "out"));
          return;
        }
        if (def.id === "zoomReset") {
          event.preventDefault();
          setUiScale(DEFAULT_UI_SCALE);
          return;
        }

        if (isVaultLocked) return;

        if (def.id === "openPalette") {
          event.preventDefault();
          toggleCommandPalette();
          return;
        }
        if (def.id === "openShortcuts") {
          event.preventDefault();
          useUiStore.getState().toggleShortcutsDialog();
          return;
        }

        if (editable) return;
        const dialogOpen = document.querySelector('[role="dialog"]') !== null;
        if (dialogOpen) return;

        switch (def.id) {
          case "newProfile":
            event.preventDefault();
            useUiStore.getState().setActiveNav("profiles");
            useUiStore.getState().openQuickCreateModal();
            return;
          case "importProfile":
            event.preventDefault();
            useUiStore.getState().setActiveNav("profiles");
            useUiStore.getState().openImportModal();
            return;
          case "stopAllRunning":
            event.preventDefault();
            void api
              .shutdownAllRunningProfiles()
              .then((count) => {
                useUiStore.getState().syncRunningProfileIds([]);
                void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
                void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
                void queryClient.invalidateQueries({ queryKey: queryKeys.runningProfileIds });
                pushToast({
                  message: t("profiles.dock.stoppedManyToast", { count }),
                  tone: "default",
                });
              })
              .catch((err) => {
                pushToast({ message: formatAppError(t, err), tone: "danger" });
              });
            return;
          case "focusSearch": {
            const input = document.querySelector<HTMLInputElement>(
              "[data-global-search]"
            );
            if (input) {
              event.preventDefault();
              input.focus();
              input.select();
            }
            return;
          }
          case "goProfiles":
            event.preventDefault();
            useUiStore.getState().setActiveNav("profiles");
            return;
          case "goProxies":
            event.preventDefault();
            useUiStore.getState().setActiveNav("proxies");
            return;
          case "goExtensions":
            event.preventDefault();
            useUiStore.getState().setActiveNav("extensions");
            return;
          case "goTrash":
            event.preventDefault();
            useUiStore.getState().setActiveNav("trash");
            return;
          case "goSettings":
            event.preventDefault();
            useUiStore.getState().setActiveNav("settings");
            return;
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isVaultLocked, pushToast, queryClient, setUiScale, t, toggleCommandPalette]);

  // Global Tauri v2 event subscriptions across all 7 onigiri://* channels (StrictMode-safe).
  React.useEffect(() => {
    return subscribeAllAppEvents({
      [CFM_EVENTS.PROFILE_STATUS_CHANGED]: (payload) => {
        if (payload.status === "running") useUiStore.getState().setLaunchIssue(payload.profile_id, null);
        setProfileLiveStatus(payload.profile_id, payload.status);
        void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        void queryClient.invalidateQueries({
          queryKey: queryKeys.runningProfileIds,
        });

        if (payload.error?.params?.operation === "clear_on_exit") {
          pushToast({ message: t("profileDrawer.clearOnExit.failed"), tone: "danger", durationMs: 6000 });
        }
        if (payload.status === "crashed") {
          setCrashedProfile({
            profileId: payload.profile_id,
            exitCode: payload.exit_code,
            error: payload.error,
            timestamp: payload.timestamp,
          });
          pushToast({
            message: payload.error
              ? formatAppError(t, payload.error)
              : t("errors.PROCESS_CRASHED", {
                  profile_id: payload.profile_id,
                  exit_code: String(payload.exit_code ?? "?"),
                }),
            tone: "danger",
            durationMs: 6000,
          });
        }
      },

      [CFM_EVENTS.KERNEL_DOWNLOAD_PROGRESS]: (payload) => {
        if (payload.phase === "completed") {
          setKernelDownload(null);
          void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
          void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        } else if (
          payload.phase === "cancelled" ||
          payload.phase === "failed"
        ) {
          setKernelDownload(null);
          void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
          void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
          if (payload.error) {
            pushToast({
              message: formatAppError(t, payload.error),
              tone: payload.phase === "cancelled" ? "default" : "danger",
            });
          }
        } else {
          setKernelDownload(payload);
        }
      },

      [CFM_EVENTS.PROXY_CHECK_PROGRESS]: (payload) => {
        if (payload.total > 0 && payload.completed >= payload.total) {
          clearProxyBatchCheck();
        } else {
          updateProxyBatchCheck(payload);
        }
        void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
        void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      },

      [CFM_EVENTS.VAULT_STATUS_CHANGED]: (payload) => {
        const hasBootstrap =
          queryClient.getQueryData<AppBootstrap>(queryKeys.bootstrap) !==
          undefined;
        const hasVaultStatus =
          queryClient.getQueryData<VaultStatus>(queryKeys.vaultStatus) !==
          undefined;

        notifyManager.batch(() => {
          if (hasBootstrap) {
            queryClient.setQueryData<AppBootstrap | undefined>(
              queryKeys.bootstrap,
              (prev) => {
                if (!prev) return prev;
                return {
                  ...prev,
                  vault_status: {
                    ...prev.vault_status,
                    mode: payload.mode,
                    unlocked: payload.unlocked,
                    portable_unprotected: payload.portable_unprotected,
                  },
                };
              }
            );
          } else {
            // Cancel any in-flight initial bootstrap (data === undefined) so a
            // stale pre-event get_app_bootstrap response cannot overwrite this
            // vault lock/unlock transition (invalidateQueries skips cancelRefetch
            // when query.state.data === undefined).
            void queryClient.cancelQueries(
              { queryKey: queryKeys.bootstrap },
              { revert: false, silent: true }
            );
          }

          if (hasVaultStatus) {
            queryClient.setQueryData<VaultStatus | undefined>(
              queryKeys.vaultStatus,
              (prev) =>
                prev
                  ? {
                      ...prev,
                      mode: payload.mode,
                      unlocked: payload.unlocked,
                      portable_unprotected: payload.portable_unprotected,
                    }
                  : prev
            );
          } else {
            void queryClient.cancelQueries(
              { queryKey: queryKeys.vaultStatus },
              { revert: false, silent: true }
            );
          }

          if (!payload.unlocked) {
            // Immediately cancel in-flight TOTP IPCs and purge cached codes in the same batch.
            purgeDecryptedTotpCache(queryClient);
          }

          void queryClient.invalidateQueries({ queryKey: queryKeys.vaultStatus });
          void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        });

        if (!payload.unlocked) {
          if (payload.reason === "idle_timeout") {
            pushToast({
              message: t("vault.lockedIdleToast"),
              tone: "warning",
            });
          }
        } else {
          void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
          void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
          void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
          void queryClient.invalidateQueries({
            queryKey: queryKeys.runningProfileIds,
          });
        }
      },

      [CFM_EVENTS.KERNEL_UA_SYNCED]: (payload) => {
        void queryClient.invalidateQueries({ queryKey: queryKeys.kernels });
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
        pushToast({
          message: t("settings.kernels.uaSyncedToast", {
            version: payload.new_version,
            count: payload.affected_profiles,
          }),
          tone: "default",
        });
      },

      [CFM_EVENTS.APP_CLOSE_REQUESTED]: async (payload) => {
        // Repeated X / Alt+F4 (or tray Quit) is one request while either prompt is open.
        if (checkingClose.current || useUiStore.getState().exitGuard !== null) return;
        checkingClose.current = true;
        try {
          if (await mayExitApp()) setExitGuard(payload);
        } finally {
          checkingClose.current = false;
        }
      },

      [CFM_EVENTS.HUMAN_TAKEOVER_UPDATED]: (payload) => {
        void queryClient.invalidateQueries({
          queryKey: queryKeys.humanTakeoversAll,
        });
        void queryClient.invalidateQueries({
          queryKey: queryKeys.localApiStatus,
        });
        void queryClient.invalidateQueries({
          queryKey: queryKeys.securityAuditLogsAll,
        });
        if (payload.status === "pending" && payload.profile_name) {
          pushToast({
            message: t("settings.agents.takeoverRequestedToast", {
              profile: payload.profile_name,
              reason: payload.reason ?? "human_review",
            }),
            tone: "warning",
            durationMs: 8000,
          });
        }
      },
    });
  }, [
    clearProxyBatchCheck,
    pushToast,
    queryClient,
    setCrashedProfile,
    setExitGuard,
    setKernelDownload,
    setProfileLiveStatus,
    t,
    updateProxyBatchCheck,
  ]);

  const handleVaultUnlocked = React.useCallback(
    (status: VaultStatus) => {
      queryClient.setQueryData<AppBootstrap | undefined>(
        queryKeys.bootstrap,
        (prev) => (prev ? { ...prev, vault_status: status } : prev)
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.vaultStatus });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.runningProfileIds,
      });
    },
    [queryClient]
  );

  const handleLockVault = React.useCallback(() => {
    notifyManager.batch(() => {
      queryClient.setQueryData<AppBootstrap | undefined>(
        queryKeys.bootstrap,
        (prev) =>
          prev
            ? {
                ...prev,
                vault_status: {
                  ...prev.vault_status,
                  unlocked: false,
                },
              }
            : prev
      );
      purgeDecryptedTotpCache(queryClient);
    });
  }, [queryClient]);

  const runningCount = React.useMemo(() => {
    if (profileSnapshot.data) {
      return profileSnapshot.data.filter((row) =>
        row.runtime_status === "external_running" ||
        (liveStatuses[row.id] ?? row.runtime_status) === "running"
      ).length;
    }
    const liveValues = Object.values(liveStatuses);
    if (liveValues.length > 0) {
      return liveValues.filter((s) => s === "running").length;
    }
    return bootstrap?.counts.running_profiles ?? 0;
  }, [bootstrap?.counts.running_profiles, liveStatuses, profileSnapshot.data]);

  // Block the entire desktop UI when master password vault is locked.
  // Never mount profile, proxy, or 2FA DOM nodes underneath UnlockGate.
  if (isVaultLocked) {
    return (
      <>
        <UnlockGate brand={brand} onUnlocked={handleVaultUnlocked} />
        <ManagerExitGuardDialog />
        <ToastViewport />
      </>
    );
  }

  const renderActiveView = () => {
    if (!tauriReady) {
      return (
        <section
          aria-label={t(`nav.${activeNav}`)}
          data-testid="desktop-runtime-standby"
          className="flex flex-1 flex-col overflow-hidden bg-bg-canvas"
        >
          <header className="flex h-12 shrink-0 items-center justify-between px-4">
            <h1 className="text-[15px] font-semibold text-text-primary">
              {t(`nav.${activeNav}`)}
            </h1>
          </header>
          <div className="flex flex-1 items-center justify-center p-6 text-[13px] text-text-muted">
            {brand.app_name}
          </div>
        </section>
      );
    }

    if (bootstrapQuery.isError) {
      return (
        <section
          aria-label={t(`nav.${activeNav}`)}
          className="flex flex-1 flex-col items-center justify-center gap-3 bg-bg-canvas p-6 text-center"
        >
          <div className="flex items-center gap-2 text-[13px] text-status-danger">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{formatAppError(t, bootstrapQuery.error)}</span>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void bootstrapQuery.refetch()}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t("common.retry")}
          </Button>
          {["DATABASE_ERROR", "DATABASE_MIGRATION_FAILED"].includes(
            normalizeToCfmAppError(bootstrapQuery.error).code
          ) && <RecoveryButton />}
        </section>
      );
    }

    if (!bootstrap) {
      return (
        <section
          aria-label={t(`nav.${activeNav}`)}
          className="flex flex-1 items-center justify-center bg-bg-canvas text-[13px] text-text-muted"
        >
          {t("common.loading")}
        </section>
      );
    }

    switch (activeNav) {
      case "profiles":
        return <ProfilesView bootstrap={bootstrap} />;
      case "proxies":
        return <ProxiesView />;
      case "extensions":
        return (
          <ExtensionsView
            activeKernel={bootstrap.active_kernel}
            dataRoot={bootstrap.data_root}
          />
        );
      case "trash":
        return (
          <TrashView retentionDays={bootstrap.settings.trash_retention_days} />
        );
      case "settings":
        return <SettingsView bootstrap={bootstrap} />;
    }
  };

  return (
    <>
      <AppShell
        brand={brand}
        counts={bootstrap?.counts}
        groups={groupsQuery.data ?? []}
        activeKernel={bootstrap?.active_kernel ?? null}
        vaultStatus={vaultStatus}
        runtimeMode={bootstrap?.runtime_mode ?? "installed"}
        runningCount={runningCount}
        onLockVault={handleLockVault}
      >
        {renderActiveView()}
      </AppShell>

      <CommandPalette
        vaultStatus={vaultStatus}
        onLockVault={handleLockVault}
      />
      <ShortcutsDialog />
      <ManagerExitGuardDialog />
      {bootstrap && <MissingKernelDialog bootstrap={bootstrap} />}
    </>
  );
}

export default App;
