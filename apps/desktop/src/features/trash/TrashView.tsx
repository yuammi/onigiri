import { LoadingStatus } from "@/components/ui/LoadingStatus";
import { DistinctName } from "@/components/ui/DistinctName";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  Clock,
  RotateCcw,
  Trash2,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  ConfirmDialog,
  EmptyState,
  ProfileAvatar,
} from "@/components/ui";
import { api, type AppBootstrap, type TrashProfileEntry } from "@/lib/api";
import { formatAppError } from "@/lib/errors";
import { formatBytes, formatDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/queryKeys";
import { useScrollFade } from "@/lib/useScrollFade";
import { useUiStore } from "@/stores/uiStore";

export interface TrashViewProps {
  retentionDays?: number;
}

const DEFAULT_RETENTION_DAYS = 30;
const EXPIRING_SOON_DAYS_THRESHOLD = 5;

export function TrashView({ retentionDays }: TrashViewProps) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const scrollFadeRef = useScrollFade<HTMLDivElement>();
  const pushToast = useUiStore((s) => s.pushToast);
  const dismissToastsByTag = useUiStore((s) => s.dismissToastsByTag);

  const bootstrap = queryClient.getQueryData<AppBootstrap>(queryKeys.bootstrap);
  const effectiveRetentionDays =
    retentionDays ??
    bootstrap?.settings.trash_retention_days ??
    DEFAULT_RETENTION_DAYS;

  const [entryToPurge, setEntryToPurge] =
    React.useState<TrashProfileEntry | null>(null);
  const [emptyTrashOpen, setEmptyTrashOpen] = React.useState(false);
  const [restoringId, setRestoringId] = React.useState<string | null>(null);

  const trashQuery = useQuery({
    queryKey: queryKeys.trash,
    queryFn: () => api.listTrashProfiles(),
  });

  const entries = trashQuery.data ?? [];

  const cleanupExpiredMutation = useMutation({
    mutationFn: () => api.cleanupExpiredTrash(),
    onSuccess: (result) => {
      dismissToastsByTag("trash-undo");
      void queryClient.invalidateQueries({ queryKey: queryKeys.trash });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      pushToast({
        message: t("trash.cleanupToast", { count: result.purged_count }),
        tone: result.purged_count > 0 ? "success" : "default",
      });
    },
    onError: (err) => {
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    },
  });

  const emptyTrashMutation = useMutation({
    mutationFn: () => api.emptyTrash(),
    onSuccess: (purgedCount) => {
      dismissToastsByTag("trash-undo");
      void queryClient.invalidateQueries({ queryKey: queryKeys.trash });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      setEmptyTrashOpen(false);
      pushToast({
        message: t("trash.emptiedToast", { count: purgedCount }),
        tone: "default",
      });
    },
    onError: (err) => {
      setEmptyTrashOpen(false);
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    },
  });

  const restoreMutation = useMutation({
    mutationFn: (entry: TrashProfileEntry) =>
      api.restoreTrashProfile(entry.profile.id),
    onMutate: (entry) => {
      setRestoringId(entry.profile.id);
    },
    onSuccess: (restored, entry) => {
      dismissToastsByTag(`trash-undo:${entry.profile.id}`);
      void queryClient.invalidateQueries({ queryKey: queryKeys.trash });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
      void queryClient.invalidateQueries({ queryKey: queryKeys.tags });
      pushToast({
        message: t("trash.restoredToast", {
          name: restored.name || entry.profile.name,
        }),
        tone: "success",
      });
    },
    onError: (err) => {
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    },
    onSettled: () => {
      setRestoringId(null);
    },
  });

  const purgeMutation = useMutation({
    mutationFn: (entry: TrashProfileEntry) =>
      api.purgeTrashProfile(entry.profile.id),
    onSuccess: (_data, entry) => {
      dismissToastsByTag(`trash-undo:${entry.profile.id}`);
      void queryClient.invalidateQueries({ queryKey: queryKeys.trash });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      setEntryToPurge(null);
      pushToast({
        message: t("trash.purgedToast", { name: entry.profile.name }),
        tone: "default",
      });
    },
    onError: (err) => {
      setEntryToPurge(null);
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    },
  });

  return (
    <section
      aria-label={t("trash.title")}
      data-testid="trash-view"
      className="flex min-h-0 flex-1 flex-col overflow-hidden bg-bg-canvas"
    >
      {/* Main Scrollable Studio Canvas (matches Profiles & Proxies rhythm) */}
      <div
        ref={scrollFadeRef}
        className="cfm-scroll-fade flex min-h-0 flex-1 flex-col overflow-auto bg-bg-canvas"
      >
        <PageBody>
          <PageHeader
            title={t("trash.title")}
            summary={
              <>
                <span className="inline-flex items-center gap-1 tabular-nums">
                  <span>{t("profiles.metrics.total")}</span>
                  <strong
                    data-testid="trash-count"
                    className="font-semibold text-text-primary"
                  >
                    {entries.length}
                  </strong>
                </span>
                <span
                  data-testid="trash-retention-notice"
                  className="inline-flex min-w-0 items-center gap-1.5"
                >
                  <Clock className="h-3.5 w-3.5 shrink-0 text-text-muted" />
                  <span>
                    {t("trash.retentionHint", { days: effectiveRetentionDays })}
                  </span>
                </span>
              </>
            }
          >
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="toolbar"
                data-testid="trash-cleanup-expired-btn"
                loading={cleanupExpiredMutation.isPending}
                onClick={() => cleanupExpiredMutation.mutate()}
              >
                {!cleanupExpiredMutation.isPending && (
                  <Clock className="h-3.5 w-3.5" />
                )}
                {t("trash.cleanupExpired")}
              </Button>

              <Button
                variant="danger-outline"
                size="toolbar"
                data-testid="trash-empty-btn"
                disabled={entries.length === 0 || emptyTrashMutation.isPending}
                onClick={() => setEmptyTrashOpen(true)}
              >
                <Trash2 className="h-3.5 w-3.5" />
                {t("trash.emptyTrash")}
              </Button>
            </div>
          </PageHeader>
        {trashQuery.isLoading ? (
          <LoadingStatus />
        ) : trashQuery.isError ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3.5 py-2.5 text-[12.5px] text-status-danger">
            <div className="flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{formatAppError(t, trashQuery.error)}</span>
            </div>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => void trashQuery.refetch()}
            >
              {t("common.retry")}
            </Button>
          </div>
        ) : entries.length === 0 ? (
          <EmptyState
            illustration="trash"
            className="flex-1 pb-12"
            title={t("trash.emptyTitle")}
            description={t("trash.emptyDesc")}
          />
        ) : (
          <div className="table-container min-w-0 overflow-x-auto">
            <table className="cfm-data-table w-full table-fixed text-left">
              <thead>
                <tr>
                  <th scope="col" className="px-3 py-1.5 font-medium">
                    {t("trash.columns.profile")}
                  </th>
                  <th
                    scope="col"
                    className="hidden px-2 py-1.5 font-medium sm:table-cell sm:w-[120px] md:w-[138px] lg:w-[18%]"
                  >
                    {t("trash.columns.deletedAt")}
                  </th>
                  <th
                    scope="col"
                    className="w-[92px] px-2 py-1.5 font-medium sm:w-[98px] md:w-[104px] lg:w-[116px]"
                  >
                    {t("trash.columns.expiresIn")}
                  </th>
                  <th
                    scope="col"
                    className="hidden px-2 py-1.5 font-medium md:table-cell md:w-[72px] lg:w-[80px]"
                  >
                    {t("trash.columns.size")}
                  </th>
                  <th
                    scope="col"
                    className="w-[148px] px-3 py-1.5 text-right font-medium sm:w-[160px] md:w-[164px] lg:w-[272px]"
                  >
                    {t("trash.columns.actions")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => {
                  const isExpiringSoon =
                    entry.days_remaining <= EXPIRING_SOON_DAYS_THRESHOLD;
                  const isRestoring = restoringId === entry.profile.id;
                  const expiryLabel =
                    entry.days_remaining <= 0
                      ? t("trash.expiresToday")
                      : t("trash.daysRemaining", {
                          days: entry.days_remaining,
                        });
                  const deletedAtText = formatDateTime(
                    entry.deleted_at,
                    i18n.language
                  );

                  return (
                    <tr
                      key={entry.profile.id}
                      data-table-row=""
                      data-testid={`trash-row-${entry.profile.id}`}
                    >
                      <td className="overflow-hidden px-3 py-2.5 align-middle">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <ProfileAvatar
                            name={entry.profile.name}
                            color={entry.profile.color}
                            avatarIcon={entry.profile.avatar_icon}
                            status="idle"
                            size="sm"
                            className="opacity-75"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex min-w-0 items-center gap-1.5">
                              <span
                                title={entry.profile.name}
                                className="min-w-0 truncate text-[12.5px] font-medium leading-4 text-text-primary"
                              >
                                <DistinctName name={entry.profile.name} />
                              </span>
                              {entry.profile.status_badge && (
                                <Badge variant="neutral" className="shrink-0">
                                  {entry.profile.status_badge}
                                </Badge>
                              )}
                            </div>
                            {entry.profile.notes && (
                              <p
                                title={entry.profile.notes}
                                className="mt-0.5 truncate text-[11px] leading-4 text-text-secondary"
                              >
                                {entry.profile.notes}
                              </p>
                            )}
                          </div>
                        </div>
                      </td>

                      <td className="hidden overflow-hidden px-2 py-2.5 align-middle whitespace-nowrap sm:table-cell">
                        <span
                          title={deletedAtText}
                          className="block truncate text-[11.5px] tabular-nums text-text-secondary"
                        >
                          {deletedAtText}
                        </span>
                      </td>

                      <td className="overflow-hidden px-2 py-2.5 align-middle whitespace-nowrap">
                        <Badge
                          variant={isExpiringSoon ? "warn" : "neutral"}
                          className="max-w-full truncate tabular-nums"
                          data-testid={`trash-expiry-${entry.profile.id}`}
                          data-variant={isExpiringSoon ? "warn" : "neutral"}
                        >
                          {expiryLabel}
                        </Badge>
                      </td>

                      <td className="hidden overflow-hidden px-2 py-2.5 align-middle whitespace-nowrap md:table-cell">
                        <span className="block truncate text-[12px] tabular-nums text-text-secondary">
                          {formatBytes(entry.size_bytes)}
                        </span>
                      </td>

                      <td className="overflow-hidden px-3 py-2.5 align-middle text-right whitespace-nowrap">
                        <div className="inline-flex max-w-full items-center justify-end gap-1.5">
                          <Button
                            variant="secondary"
                            size="xs"
                            data-testid={`trash-restore-btn-${entry.profile.id}`}
                            loading={isRestoring}
                            onClick={() => restoreMutation.mutate(entry)}
                          >
                            {!isRestoring && (
                              <RotateCcw className="h-3 w-3 shrink-0" />
                            )}
                            {t("trash.restore")}
                          </Button>

                          <Button
                            variant="danger-outline"
                            size="xs"
                            title={t("trash.purge")}
                            data-testid={`trash-purge-btn-${entry.profile.id}`}
                            disabled={isRestoring}
                            className="cfm-row-reveal shrink-0"
                            onClick={() => setEntryToPurge(entry)}
                          >
                            <Trash2 className="h-3 w-3 shrink-0" />
                            <span className="sr-only lg:not-sr-only">
                              {t("trash.purge")}
                            </span>
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        </PageBody>
      </div>

      {/* Delete Permanently Confirmation */}
      <ConfirmDialog
        open={entryToPurge !== null}
        onOpenChange={(open) => {
          if (!open && !purgeMutation.isPending) {
            setEntryToPurge(null);
          }
        }}
        title={t("trash.purgeTitle")}
        description={t("trash.purgeConfirm", {
          name: entryToPurge?.profile.name ?? "",
        })}
        confirmLabel={t("trash.purge")}
        variant="danger"
        loading={purgeMutation.isPending}
        onConfirm={() => {
          if (entryToPurge) {
            purgeMutation.mutate(entryToPurge);
          }
        }}
      />

      {/* Empty Trash Confirmation */}
      <ConfirmDialog
        open={emptyTrashOpen}
        onOpenChange={(open) => {
          if (!open && !emptyTrashMutation.isPending) {
            setEmptyTrashOpen(false);
          }
        }}
        title={t("trash.emptyTrashTitle")}
        description={t("trash.emptyTrashConfirm", { count: entries.length })}
        confirmLabel={t("trash.emptyTrash")}
        variant="danger"
        loading={emptyTrashMutation.isPending}
        onConfirm={() => {
          emptyTrashMutation.mutate();
        }}
      />
    </section>
  );
}
