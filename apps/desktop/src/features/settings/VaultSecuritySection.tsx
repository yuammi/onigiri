import * as React from "react";
import { notifyManager, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldOff,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import {
  api,
  type AppBootstrap,
  type AppSettings,
  type VaultStatus,
} from "@/lib/api";
import { formatAppError } from "@/lib/errors";
import { purgeDecryptedTotpCache } from "@/lib/queryClient";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface VaultSecuritySectionProps {
  vaultStatus: VaultStatus;
  settings: AppSettings;
}

type VaultFormMode = "enable" | "change" | "disable" | null;

const IDLE_PRESETS = [5, 15, 30, 60] as const;

function getPlatformLabel(): string {
  if (typeof navigator !== "undefined" && navigator.platform) {
    return navigator.platform;
  }
  return "OS";
}

export function VaultSecuritySection({
  vaultStatus,
  settings,
}: VaultSecuritySectionProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const [activeForm, setActiveForm] = React.useState<VaultFormMode>(null);
  const [currentPassword, setCurrentPassword] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [confirmPassword, setConfirmPassword] = React.useState("");
  const [formError, setFormError] = React.useState<string | null>(null);

  const resetForm = React.useCallback(() => {
    setActiveForm(null);
    setCurrentPassword("");
    setNewPassword("");
    setConfirmPassword("");
    setFormError(null);
  }, []);

  const syncVaultStatus = React.useCallback(
    (nextStatus: VaultStatus) => {
      queryClient.setQueryData(queryKeys.vaultStatus, nextStatus);
      queryClient.setQueryData<AppBootstrap | undefined>(
        queryKeys.bootstrap,
        (prev) =>
          prev
            ? {
                ...prev,
                vault_status: nextStatus,
                settings: {
                  ...prev.settings,
                  idle_lock_minutes: nextStatus.idle_lock_minutes,
                },
              }
            : prev
      );
      queryClient.setQueryData<AppSettings | undefined>(
        queryKeys.settings,
        (prev) =>
          prev
            ? { ...prev, idle_lock_minutes: nextStatus.idle_lock_minutes }
            : prev
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.vaultStatus });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
    },
    [queryClient]
  );

  const enableMutation = useMutation({
    mutationFn: (password: string) => api.enableMasterPassword(password),
    onSuccess: (nextStatus) => {
      syncVaultStatus(nextStatus);
      resetForm();
      pushToast({ message: t("settings.vault.enabledToast"), tone: "success" });
    },
    onError: (err) => {
      setFormError(formatAppError(t, err));
    },
  });

  const changeMutation = useMutation({
    mutationFn: ({ current, next }: { current: string; next: string }) =>
      api.changeMasterPassword(current, next),
    onSuccess: (nextStatus) => {
      syncVaultStatus(nextStatus);
      resetForm();
      pushToast({ message: t("settings.vault.changedToast"), tone: "success" });
    },
    onError: (err) => {
      setFormError(formatAppError(t, err));
    },
  });

  const disableMutation = useMutation({
    mutationFn: (current: string) => api.disableMasterPassword(current),
    onSuccess: (nextStatus) => {
      syncVaultStatus(nextStatus);
      resetForm();
      pushToast({
        message: t("settings.vault.disabledToast"),
        tone: "success",
      });
    },
    onError: (err) => {
      setFormError(formatAppError(t, err));
    },
  });

  const lockMutation = useMutation({
    mutationFn: () => api.lockVault(),
    onSuccess: (nextStatus) => {
      notifyManager.batch(() => {
        syncVaultStatus(nextStatus);
        purgeDecryptedTotpCache(queryClient);
      });
      resetForm();
      pushToast({ message: t("settings.vault.lockedToast"), tone: "default" });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const idleLockMutation = useMutation({
    mutationFn: (minutes: number | null) => api.setIdleLockMinutes(minutes),
    onSuccess: (nextStatus) => {
      syncVaultStatus(nextStatus);
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const handleEnableSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      setFormError(t("settings.vault.passwordMismatch"));
      return;
    }
    setFormError(null);
    enableMutation.mutate(newPassword);
  };

  const handleChangeSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      setFormError(t("settings.vault.passwordMismatch"));
      return;
    }
    setFormError(null);
    changeMutation.mutate({ current: currentPassword, next: newPassword });
  };

  const handleDisableSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    disableMutation.mutate(currentPassword);
  };

  const currentIdleMinutes =
    vaultStatus.idle_lock_minutes !== undefined
      ? vaultStatus.idle_lock_minutes
      : settings.idle_lock_minutes;
  const idleSelectValue =
    currentIdleMinutes === null ? "off" : String(currentIdleMinutes);

  const openForm = (mode: VaultFormMode) => {
    setCurrentPassword("");
    setNewPassword("");
    setConfirmPassword("");
    setFormError(null);
    setActiveForm((prev) => (prev === mode ? null : mode));
  };

  return (
    <div>
      {/* Warning Banners (Portable Unprotected & File Fallback) */}
      {(vaultStatus.portable_unprotected ||
        vaultStatus.key_storage === "file_fallback") && (
        <div className="space-y-2.5 px-4 py-3.5">
          {vaultStatus.portable_unprotected && (
            <div
              role="alert"
              data-testid="portable-unprotected-banner"
              className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg p-3"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-status-warn" />
              <div className="min-w-0 space-y-0.5">
                <div className="text-[13px] font-semibold text-text-primary">
                  {t("settings.vault.portableWarningTitle")}
                </div>
                <p className="text-[12px] leading-[1.6] text-text-secondary">
                  {t("settings.vault.portableWarning")}
                </p>
              </div>
            </div>
          )}

          {vaultStatus.key_storage === "file_fallback" && (
            <div
              role="status"
              data-testid="vault-file-fallback-notice"
              className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg p-3"
            >
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-status-warn" />
              <div className="min-w-0 space-y-0.5">
                <div className="text-[13px] font-semibold text-text-primary">
                  {t("settings.vault.storage.file_fallback")}
                </div>
                <p className="text-[12px] leading-[1.6] text-text-secondary">
                  {t("errors.KEYSTORE_UNAVAILABLE", {
                    platform: getPlatformLabel(),
                  })}
                </p>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Vault Status & Key Storage */}
      <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5">
        <div className="flex flex-wrap items-center gap-6">
          <div className="space-y-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
              {t("settings.vault.statusLabel")}
            </div>
            <Badge
              data-testid="vault-mode-badge"
              variant={
                vaultStatus.mode === "master_password" ? "ok" : "neutral"
              }
            >
              {t(`settings.vault.mode.${vaultStatus.mode}`)}
            </Badge>
          </div>

          <div className="space-y-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
              {t("settings.vault.keyStorageLabel")}
            </div>
            <Badge
              data-testid="vault-storage-badge"
              variant={
                vaultStatus.key_storage === "portable_file" ||
                vaultStatus.key_storage === "file_fallback"
                  ? "warn"
                  : "neutral"
              }
            >
              {t(`settings.vault.storage.${vaultStatus.key_storage}`)}
            </Badge>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center gap-2">
          {vaultStatus.mode === "seamless" ? (
            <Button
              variant="primary"
              size="sm"
              data-testid="vault-enable-master-btn"
              onClick={() => openForm("enable")}
            >
              <KeyRound className="h-3.5 w-3.5" />
              {t("settings.vault.enableMasterPassword")}
            </Button>
          ) : (
            <>
              <Button
                variant="secondary"
                size="sm"
                data-testid="vault-change-master-btn"
                onClick={() => openForm("change")}
              >
                <KeyRound className="h-3.5 w-3.5" />
                {t("settings.vault.changeMasterPassword")}
              </Button>
              <Button
                variant="danger-outline"
                size="sm"
                data-testid="vault-disable-master-btn"
                onClick={() => openForm("disable")}
              >
                <ShieldOff className="h-3.5 w-3.5" />
                {t("settings.vault.disableMasterPassword")}
              </Button>
              <Button
                variant="warning"
                size="sm"
                data-testid="vault-lock-now-btn"
                loading={lockMutation.isPending}
                onClick={() => lockMutation.mutate()}
              >
                <Lock className="h-3.5 w-3.5" />
                {t("settings.vault.lockNow")}
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Inline Master Password Forms */}
      {activeForm === "enable" && vaultStatus.mode === "seamless" && (
        <form
          data-testid="vault-enable-form"
          onSubmit={handleEnableSubmit}
          className="space-y-3 bg-bg-surface-subtle/60 px-4 py-3.5"
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="vault-enable-new-password"
                className="mb-1 block text-[12px] font-medium text-text-primary"
              >
                {t("settings.vault.newPassword")}
              </label>
              <Input
                id="vault-enable-new-password"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => {
                  setNewPassword(e.target.value);
                  if (formError) setFormError(null);
                }}
                error={formError !== null}
              />
            </div>
            <div>
              <label
                htmlFor="vault-enable-confirm-password"
                className="mb-1 block text-[12px] font-medium text-text-primary"
              >
                {t("settings.vault.confirmPassword")}
              </label>
              <Input
                id="vault-enable-confirm-password"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  if (formError) setFormError(null);
                }}
                error={formError !== null}
              />
            </div>
          </div>

          {formError && (
            <div
              role="alert"
              className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
            >
              {formError}
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={resetForm}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              disabled={!newPassword || !confirmPassword}
              loading={enableMutation.isPending}
            >
              {t("settings.vault.enableMasterPassword")}
            </Button>
          </div>
        </form>
      )}

      {activeForm === "change" && vaultStatus.mode === "master_password" && (
        <form
          data-testid="vault-change-form"
          onSubmit={handleChangeSubmit}
          className="space-y-3 bg-bg-surface-subtle/60 px-4 py-3.5"
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label
                htmlFor="vault-change-current-password"
                className="mb-1 block text-[12px] font-medium text-text-primary"
              >
                {t("settings.vault.currentPassword")}
              </label>
              <Input
                id="vault-change-current-password"
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => {
                  setCurrentPassword(e.target.value);
                  if (formError) setFormError(null);
                }}
                error={formError !== null}
              />
            </div>
            <div>
              <label
                htmlFor="vault-change-new-password"
                className="mb-1 block text-[12px] font-medium text-text-primary"
              >
                {t("settings.vault.newPassword")}
              </label>
              <Input
                id="vault-change-new-password"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => {
                  setNewPassword(e.target.value);
                  if (formError) setFormError(null);
                }}
                error={formError !== null}
              />
            </div>
            <div>
              <label
                htmlFor="vault-change-confirm-password"
                className="mb-1 block text-[12px] font-medium text-text-primary"
              >
                {t("settings.vault.confirmPassword")}
              </label>
              <Input
                id="vault-change-confirm-password"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  if (formError) setFormError(null);
                }}
                error={formError !== null}
              />
            </div>
          </div>

          {formError && (
            <div
              role="alert"
              className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
            >
              {formError}
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={resetForm}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              disabled={!currentPassword || !newPassword || !confirmPassword}
              loading={changeMutation.isPending}
            >
              {t("settings.vault.changeMasterPassword")}
            </Button>
          </div>
        </form>
      )}

      {activeForm === "disable" && vaultStatus.mode === "master_password" && (
        <form
          data-testid="vault-disable-form"
          onSubmit={handleDisableSubmit}
          className="space-y-3 bg-bg-surface-subtle/60 px-4 py-3.5"
        >
          <div className="max-w-sm">
            <label
              htmlFor="vault-disable-current-password"
              className="mb-1 block text-[12px] font-medium text-text-primary"
            >
              {t("settings.vault.currentPassword")}
            </label>
            <Input
              id="vault-disable-current-password"
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => {
                setCurrentPassword(e.target.value);
                if (formError) setFormError(null);
              }}
              error={formError !== null}
            />
          </div>

          {formError && (
            <div
              role="alert"
              className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
            >
              {formError}
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={resetForm}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="danger"
              size="sm"
              disabled={!currentPassword}
              loading={disableMutation.isPending}
            >
              {t("settings.vault.disableMasterPassword")}
            </Button>
          </div>
        </form>
      )}

      {/* Idle Auto-Lock */}
      <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5">
        <div className="min-w-0 flex-1">
          <label
            htmlFor="settings-idle-lock-trigger"
            className="block text-[13px] font-medium text-text-primary"
          >
            {t("settings.vault.idleLock")}
          </label>
        </div>
        <div className="w-44 shrink-0">
          <Select
            value={idleSelectValue}
            disabled={idleLockMutation.isPending}
            onValueChange={(val) => {
              idleLockMutation.mutate(val === "off" ? null : Number(val));
            }}
          >
            <SelectTrigger
              id="settings-idle-lock-trigger"
              data-testid="settings-idle-lock-select"
              aria-label={t("settings.vault.idleLock")}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="off">
                {t("settings.vault.idleLockOff")}
              </SelectItem>
              {IDLE_PRESETS.map((minutes) => (
                <SelectItem key={minutes} value={String(minutes)}>
                  {t("settings.vault.idleLockMinutes", { minutes })}
                </SelectItem>
              ))}
              {currentIdleMinutes !== null &&
                !IDLE_PRESETS.includes(
                  currentIdleMinutes as (typeof IDLE_PRESETS)[number]
                ) && (
                  <SelectItem value={String(currentIdleMinutes)}>
                    {t("settings.vault.idleLockMinutes", {
                      minutes: currentIdleMinutes,
                    })}
                  </SelectItem>
                )}
            </SelectContent>
          </Select>
        </div>
      </div>
    </div>
  );
}
