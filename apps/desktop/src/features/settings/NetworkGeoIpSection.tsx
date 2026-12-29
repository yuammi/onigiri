import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FolderInput, Globe } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  PathInput,
  Switch,
} from "@/components/ui";
import { api, type AppBootstrap, type AppSettings } from "@/lib/api";
import { formatAppError } from "@/lib/errors";
import { formatBytes, formatDateTime } from "@/lib/format";
import { pickOpenFile } from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface NetworkGeoIpSectionProps {
  bootstrap: AppBootstrap;
  settings: AppSettings;
}

export function NetworkGeoIpSection({
  bootstrap,
  settings,
}: NetworkGeoIpSectionProps) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const [mmdbModalOpen, setMmdbModalOpen] = React.useState(false);
  const [mmdbPathInput, setMmdbPathInput] = React.useState("");
  const [mmdbError, setMmdbError] = React.useState<string | null>(null);

  const geoipQuery = useQuery({
    queryKey: queryKeys.geoipStatus,
    queryFn: () => api.getGeoipStatus(),
    placeholderData: bootstrap.geoip_status,
  });

  const geoipStatus = geoipQuery.data ?? bootstrap.geoip_status;

  const strictProxyMutation = useMutation({
    mutationFn: (enabled: boolean) =>
      api.updateSettings({ strict_proxy_mode: enabled }),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.settings, updated);
      queryClient.setQueryData<AppBootstrap | undefined>(
        queryKeys.bootstrap,
        (prev) => (prev ? { ...prev, settings: updated } : prev)
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const importGeoipMutation = useMutation({
    mutationFn: (srcPath: string) => api.importGeoipMmdb(srcPath),
    onSuccess: (nextStatus) => {
      setMmdbError(null);
      setMmdbModalOpen(false);
      setMmdbPathInput("");
      queryClient.setQueryData(queryKeys.geoipStatus, nextStatus);
      queryClient.setQueryData<AppBootstrap | undefined>(
        queryKeys.bootstrap,
        (prev) => (prev ? { ...prev, geoip_status: nextStatus } : prev)
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.geoipStatus });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
      pushToast({
        message: t("settings.network.geoipImportedToast"),
        tone: "success",
      });
    },
    onError: (err) => {
      const msg = formatAppError(t, err);
      setMmdbError(msg);
      pushToast({ message: msg, tone: "danger" });
    },
  });

  const handleImportGeoipClick = async () => {
    const picked = await pickOpenFile({
      title: t("settings.network.importMmdb"),
      filters: [{ name: "MaxMind GeoIP Database", extensions: ["mmdb"] }],
    });
    if (picked) {
      importGeoipMutation.mutate(picked);
      return;
    }
    setMmdbError(null);
    setMmdbModalOpen(true);
  };

  const handleBrowseMmdbInModal = async () => {
    const picked = await pickOpenFile({
      title: t("settings.network.importMmdb"),
      filters: [{ name: "MaxMind GeoIP Database", extensions: ["mmdb"] }],
    });
    if (picked) {
      setMmdbPathInput(picked);
      setMmdbError(null);
    }
  };

  return (
    <div>
      {/* Strict Proxy Policy */}
      <div className="flex items-start justify-between gap-4 px-4 py-3.5">
        <div className="min-w-0 flex-1">
          <label
            htmlFor="settings-strict-proxy-switch"
            className="block text-[13px] font-medium text-text-primary cursor-pointer"
          >
            {t("settings.network.strictProxy")}
          </label>
          <p className="mt-1 text-[12px] leading-[1.6] text-text-secondary">
            {t("settings.network.strictProxyDesc")}
          </p>
        </div>
        <Switch
          id="settings-strict-proxy-switch"
          data-testid="settings-strict-proxy-switch"
          aria-label={t("settings.network.strictProxy")}
          checked={settings.strict_proxy_mode}
          disabled={strictProxyMutation.isPending}
          onCheckedChange={(checked) => strictProxyMutation.mutate(checked)}
        />
      </div>

      {/* Offline GeoIP .mmdb */}
      <div
        data-testid="settings-geoip-block"
        className="space-y-2.5 px-4 py-3.5"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Globe className="h-3.5 w-3.5 shrink-0 text-text-muted" />
              <span className="text-[13px] font-medium text-text-primary">
                {t("settings.network.geoipTitle")}
              </span>
              <Badge
                data-testid="settings-geoip-badge"
                variant={geoipStatus.available ? "ok" : "neutral"}
              >
                {geoipStatus.available
                  ? t("settings.network.geoipSource.local_mmdb")
                  : t("settings.network.geoipSource.remote_fallback")}
              </Badge>
            </div>
            <div className="text-[12px] text-text-secondary">
              {geoipStatus.available
                ? t("settings.network.geoipLoaded", {
                    size: formatBytes(geoipStatus.file_size_bytes),
                  })
                : t("settings.network.geoipMissing")}
            </div>
            {geoipStatus.available && (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-text-muted">
                {geoipStatus.rel_path && (
                  <span className="font-mono tabular-nums">{geoipStatus.rel_path}</span>
                )}
                {geoipStatus.database_type && (
                  <span>{geoipStatus.database_type}</span>
                )}
                {geoipStatus.build_epoch != null && (
                  <span className="tabular-nums">
                    {formatDateTime(geoipStatus.build_epoch, i18n.language)}
                  </span>
                )}
              </div>
            )}
            <p className="text-[12px] leading-[1.6] text-text-muted">
              {t("settings.network.geoipFallbackNote")}
            </p>
          </div>

          <Button
            variant="secondary"
            size="sm"
            data-testid="settings-import-geoip"
            loading={importGeoipMutation.isPending && !mmdbModalOpen}
            onClick={() => {
              void handleImportGeoipClick();
            }}
          >
            <FolderInput className="h-3.5 w-3.5" />
            {t("settings.network.importMmdb")}
          </Button>
        </div>
      </div>

      {/* GeoIP .mmdb Manual Path Fallback Dialog */}
      <Dialog
        open={mmdbModalOpen}
        onOpenChange={(open) => {
          setMmdbModalOpen(open);
          if (!open) {
            setMmdbError(null);
          }
        }}
      >
        <DialogContent
          aria-describedby={undefined}
          className="max-w-[460px]"
          closeLabel={t("common.close")}
        >
          <DialogHeader>
            <DialogTitle>{t("settings.network.importMmdb")}</DialogTitle>
          </DialogHeader>
          <form
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
            onSubmit={(e) => {
              e.preventDefault();
              const trimmed = mmdbPathInput.trim();
              if (!trimmed) return;
              importGeoipMutation.mutate(trimmed);
            }}
          >
            <DialogBody className="space-y-3">
              <PathInput
                value={mmdbPathInput}
                onChange={(e) => {
                  setMmdbPathInput(e.target.value);
                  if (mmdbError) setMmdbError(null);
                }}
                placeholder={t("settings.network.mmdbPathPlaceholder")}
                aria-label={t("settings.network.importMmdb")}
                error={mmdbError !== null}
                disabled={importGeoipMutation.isPending}
                onBrowse={handleBrowseMmdbInModal}
              />
              {mmdbError && (
                <div
                  role="alert"
                  className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
                >
                  {mmdbError}
                </div>
              )}
            </DialogBody>
            <DialogFooter>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setMmdbModalOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={!mmdbPathInput.trim()}
                loading={importGeoipMutation.isPending}
              >
                {t("settings.network.importMmdb")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
