import { useWork } from "@/features/work/context";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { DatabaseBackup, FolderOpen, HardDrive, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui";
import { RecoveryButton } from "@/features/recovery/RecoveryButton";
import { api } from "@/lib/api";
import { formatAppError } from "@/lib/errors";
import { formatBytes, formatDateTime } from "@/lib/format";
import { revealPathInFileManager, writeClipboardText } from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export function BackupsSettingsSection({ dataRoot }: { dataRoot: string }) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const backupsQuery = useQuery({
    queryKey: queryKeys.backups,
    queryFn: () => api.listDbBackups(),
  });

  const storageQuery = useQuery({
    queryKey: queryKeys.storageUsage,
    queryFn: () => api.inspectStorageUsage(),
    enabled: typeof api.inspectStorageUsage === "function",
  });

  const createBackupMutation = useMutation({
    mutationFn: () => api.createDbBackupNow(),
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.backups });
      void queryClient.invalidateQueries({ queryKey: queryKeys.storageUsage });
      pushToast({
        message: t("settings.backups.createdToast", {
          fileName: created.file_name,
        }),
        tone: "success",
      });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const backups = backupsQuery.data ?? [];
  const storage = storageQuery.data ?? null;
  // Reveal a listed snapshot to open its containing folder. Revealing the
  // directory itself would select "backups" one level above the files.
  const latest = backups[0];
  const work = useWork();
  const separator = dataRoot.includes("\\") ? "\\" : "/";
  const folder = [dataRoot.replace(/[\\/]+$/, ""), "db", "backups"].join(separator);
  const canReveal = Boolean(dataRoot && latest &&
    /^manager-\d{8}-\d{6}(?:-\d+)?\.db$/.test(latest.file_name) &&
    latest.rel_path === "db/backups/" + latest.file_name);
  const revealBackup = useMutation({
    mutationFn: (path: string) => revealPathInFileManager(path),
  });
  const copyFolder = async () => {
    const copied = await writeClipboardText(folder);
    pushToast({
      message: t(copied ? "common.copied" : "common.clipboardFailed"),
      tone: copied ? "success" : "danger",
    });
  };

  const storageBuckets = storage
    ? [
        {
          key: "kernels",
          label: t("settings.backups.storageKernels"),
          bytes: storage.kernels_bytes,
          barClass: "bg-accent",
        },
        {
          key: "profilesState",
          label: t("settings.backups.storageProfilesState"),
          bytes: storage.profiles_state_bytes,
          barClass: "bg-status-ok",
        },
        {
          key: "profilesCache",
          label: t("settings.backups.storageProfilesCache"),
          bytes: storage.profiles_safe_cache_bytes,
          barClass: "bg-status-warn",
        },
        {
          key: "extensions",
          label: t("settings.backups.storageExtensions"),
          bytes: storage.extensions_bytes,
          barClass: "bg-text-secondary",
        },
        {
          key: "trash",
          label: t("settings.backups.storageTrash"),
          bytes: storage.trash_bytes,
          barClass: "bg-status-danger",
        },
        {
          key: "logs",
          label: t("settings.backups.storageLogs"),
          bytes: storage.logs_bytes,
          barClass: "bg-text-muted",
        },
      ]
    : [];

  return (
    <div className="min-w-0">
      {work && <div className="px-4 pt-3"><Button onClick={() => work.open("snapshot")}>{t("work.snapshot")}</Button></div>}
      {/* Global Local Storage Breakdown */}
      <div
        data-testid="settings-storage-breakdown"
        className="min-w-0 space-y-3 px-4 py-3.5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 text-[13px] font-medium text-text-primary">
              <HardDrive className="h-3.5 w-3.5 shrink-0 text-text-secondary" />
              <span>{t("settings.backups.storageTitle")}</span>
            </div>
            <p className="mt-1 text-[12px] leading-[1.6] text-text-secondary">
              {t("settings.backups.storageSubtitle")}
            </p>
          </div>

          <Button
            variant="secondary"
            size="sm"
            data-testid="settings-storage-refresh-btn"
            loading={storageQuery.isFetching}
            onClick={() => void storageQuery.refetch()}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {storageQuery.isError ? t("common.retry") : t("common.refresh")}
          </Button>
        </div>

        {storageQuery.isError && (
          <p role="alert" className="text-[12px] leading-[1.6] text-status-danger">
            {t(storage ? "settings.backups.storageRefreshError" : "settings.backups.storageLoadError")}
          </p>
        )}
        {storage ? (
          <div className="space-y-3 rounded-[var(--radius-md)] bg-bg-canvas p-3">
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-[12px] font-medium text-text-secondary">
                {t("settings.backups.storageTotal")}
              </span>
              <span
                data-testid="settings-storage-total"
                className="font-mono text-[13px] font-semibold tabular-nums text-text-primary"
              >
                {formatBytes(storage.total_bytes)}
              </span>
            </div>

            {storage.total_bytes > 0 && (
              <div
                aria-hidden="true"
                className="flex h-2 w-full overflow-hidden rounded-full bg-border-hairline"
              >
                {storageBuckets
                  .filter((b) => b.bytes > 0)
                  .map((bucket) => (
                    <div
                      key={bucket.key}
                      className={bucket.barClass}
                      style={{
                        width: `${Math.max(1, (bucket.bytes / storage.total_bytes) * 100)}%`,
                      }}
                    />
                  ))}
              </div>
            )}

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {storageBuckets.map((bucket) => (
                <div
                  key={bucket.key}
                  data-testid={`settings-storage-bucket-${bucket.key}`}
                  className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] bg-bg-canvas px-2.5 py-1.5 text-[11.5px]"
                >
                  <span className="inline-flex min-w-0 items-center gap-1.5 text-text-secondary">
                    <span
                      aria-hidden="true"
                      className={`h-2 w-2 shrink-0 rounded-full ${bucket.barClass}`}
                    />
                    <span className="truncate">{bucket.label}</span>
                  </span>
                  <span className="shrink-0 font-mono text-[11px] font-medium tabular-nums text-text-primary">
                    {formatBytes(bucket.bytes)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ) : storageQuery.isLoading ? (
          <div className="rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/40 px-3 py-3 text-[12px] text-text-muted">
            {t("common.loading")}
          </div>
        ) : null}
      </div>

      {/* Rolling SQLite Online Backups */}
      <div className="min-w-0 space-y-3 px-4 py-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1">
            <div className="text-[13px] font-medium text-text-primary">
              {t("settings.backups.title")}
            </div>
            <p className="mt-1 text-[12px] leading-[1.6] text-text-secondary">
              {t("settings.backups.subtitle")}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <RecoveryButton />
            {canReveal && latest && (
              <Button
                size="sm"
                loading={revealBackup.isPending}
                onClick={() => revealBackup.mutate(folder + separator + latest.file_name)}
              >
                <FolderOpen className="h-3.5 w-3.5" />
                {t("settings.backups.openFolder")}
              </Button>
            )}
            <Button
              variant="primary"
              size="sm"
              data-testid="settings-backup-now-btn"
              loading={createBackupMutation.isPending}
              onClick={() => createBackupMutation.mutate()}
            >
              <DatabaseBackup className="h-3.5 w-3.5" />
              {createBackupMutation.isPending
                ? t("settings.backups.creatingBackup")
                : t("settings.backups.backupNow")}
            </Button>
          </div>
        </div>

        {canReveal && (revealBackup.isError || revealBackup.data === false) && (
          <div role="alert" className="text-[12px] leading-[1.6] text-status-danger">
            {t("settings.backups.folderError")}
            <div className="mt-1 flex items-center gap-2">
              <code className="select-all break-all text-text-primary">{folder}</code>
              <Button size="xs" onClick={() => void copyFolder()}>{t("common.copy")}</Button>
            </div>
          </div>
        )}

        <div className="table-container min-w-0 overflow-x-auto rounded-[var(--radius-md)]">
          <table className="w-full table-fixed border-collapse text-left">
            <thead>
              <tr className="bg-bg-surface-subtle text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                <th scope="col" className="overflow-hidden text-ellipsis whitespace-nowrap px-3 py-2">
                  {t("settings.backups.columns.fileName")}
                </th>
                <th scope="col" className="w-[76px] overflow-hidden text-ellipsis whitespace-nowrap px-3 py-2 sm:w-[92px]">
                  {t("settings.backups.columns.size")}
                </th>
                <th
                  scope="col"
                  className="w-[144px] overflow-hidden text-ellipsis whitespace-nowrap px-3 py-2 text-right sm:w-[172px]"
                >
                  {t("settings.backups.columns.createdAt")}
                </th>
              </tr>
            </thead>
            <tbody className="bg-bg-canvas">
              {backupsQuery.isError && (
                <tr>
                  <td colSpan={3} className="px-3 py-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p role="alert" className="text-[12px] leading-[1.6] text-status-danger">
                        {t(backups.length > 0 ? "settings.backups.refreshError" : "settings.backups.listError")}
                      </p>
                      <Button
                        variant="secondary"
                        size="sm"
                        loading={backupsQuery.isFetching}
                        onClick={() => void backupsQuery.refetch()}
                      >
                        {t("common.retry")}
                      </Button>
                    </div>
                  </td>
                </tr>
              )}
              {backups.length === 0 && !backupsQuery.isError ? (
                <tr>
                  <td
                    colSpan={3}
                    className="px-3 py-4 text-center text-[12px] text-text-muted [overflow-wrap:anywhere]"
                  >
                    {backupsQuery.isPending
                      ? t("common.loading")
                      : t("settings.backups.empty")}
                  </td>
                </tr>
              ) : (
                backups.map((backup) => {
                  const createdAtText = formatDateTime(
                    backup.created_at,
                    i18n.language
                  );
                  return (
                    <tr
                      key={backup.file_name}
                      className="transition-colors hover:bg-bg-surface-hover/60"
                    >
                      <td className="overflow-hidden px-3 py-2 align-middle font-mono text-[12px] tabular-nums text-text-primary">
                        <span
                          title={backup.file_name}
                          className="block truncate"
                        >
                          {backup.file_name}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 align-middle text-[12px] tabular-nums text-text-secondary">
                        {formatBytes(backup.size_bytes)}
                      </td>
                      <td className="overflow-hidden px-3 py-2 text-right align-middle text-[12px] tabular-nums text-text-secondary">
                        <span title={createdAtText} className="block truncate">
                          {createdAtText}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
