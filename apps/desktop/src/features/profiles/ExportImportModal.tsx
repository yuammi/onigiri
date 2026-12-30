import { useWork } from "@/features/work/context";
import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Eye,
  EyeOff,
  HardDrive,
  Lock,
} from "lucide-react";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import {
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  PathInput,
} from "@/components/ui";
import {
  api,
  type CfmpExportSummary,
  type EngineKind,
  type ImportProfileArchiveResponse,
  type ProfileRuntimeStatus,
} from "@/lib/api";
import { formatAppError, isArchivePasswordError } from "@/lib/errors";
import { formatBytes } from "@/lib/format";
import { pickOpenFile, pickSaveFile } from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

// eslint-disable-next-line no-control-regex
const UNSAFE_FILENAME_CHARS = /[<>:"/\\|?*\x00-\x1f]+/g;
const MAX_RECOMMENDED_ARCHIVE_ENTRIES = 50_000;

function sanitizeExportFilename(raw: string): string {
  const cleaned = raw
    .replace(UNSAFE_FILENAME_CHARS, "_")
    .trim()
    .replace(/[. ]+$/g, "");
  if (!cleaned || cleaned === "." || cleaned === ".." || /^_+$/.test(cleaned)) {
    return "profile";
  }
  return cleaned;
}

function formatCookieSnapshotWarning(
  t: TFunction,
  warning: string
): string {
  if (warning === "chromium_kernel_not_installed") {
    return t("archive.cookieSnapshotWarningNoKernel");
  }
  if (warning.startsWith("cookie_snapshot_restore_failed:")) {
    return t("archive.cookieSnapshotWarningRestoreFailed", {
      detail: warning.slice("cookie_snapshot_restore_failed:".length).trim() || "unknown",
    });
  }
  if (warning.startsWith("cookie_snapshot_invalid:")) {
    return t("archive.cookieSnapshotWarningInvalid", {
      detail: warning.slice("cookie_snapshot_invalid:".length).trim() || "invalid",
    });
  }
  return t("archive.cookieSnapshotWarningGeneric", { detail: warning });
}

export interface ExportImportModalProps {
  archiveExt?: string;
  profileStatus?: ProfileRuntimeStatus;
  engineKind?: EngineKind;
}

export function ExportImportModal({
  archiveExt = "onp",
  profileStatus = "idle",
  engineKind = "camoufox",
}: ExportImportModalProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const work = useWork();
  const modalState = useUiStore((s) => s.exportImportModal);
  const closeModal = useUiStore((s) => s.closeExportImportModal);
  const liveStatuses = useUiStore((s) => s.liveStatuses);
  const pushToast = useUiStore((s) => s.pushToast);

  const ext = (archiveExt || "onp").replace(/^\./, "");

  // Shared / Export state
  const [filePath, setFilePath] = React.useState("");
  const [encrypt, setEncrypt] = React.useState(true);
  const [password, setPassword] = React.useState("");
  const [confirmPassword, setConfirmPassword] = React.useState("");
  const [showPassword, setShowPassword] = React.useState(false);
  const [includeAccounts, setIncludeAccounts] = React.useState(true);
  const [includeExtensions, setIncludeExtensions] = React.useState(true);
  const [skipCache, setSkipCache] = React.useState(true);
  const [includeCookieSnapshot, setIncludeCookieSnapshot] = React.useState(false);

  const [submitting, setSubmitting] = React.useState(false);
  const [errorMessage, setErrorMessage] = React.useState<string | null>(null);
  const [passwordError, setPasswordError] = React.useState(false);
  const [exportSummary, setExportSummary] =
    React.useState<CfmpExportSummary | null>(null);
  const [importSummary, setImportSummary] =
    React.useState<ImportProfileArchiveResponse | null>(null);

  const importPasswordRef = React.useRef<HTMLInputElement | null>(null);

  const isExport = modalState.mode === "export";
  const isChromium = engineKind === "chromium";

  const diskUsageQuery = useQuery({
    queryKey: queryKeys.profileDiskUsage(modalState.profileId ?? ""),
    queryFn: () => api.inspectProfileDiskUsage(modalState.profileId!),
    enabled:
      modalState.open &&
      isExport &&
      Boolean(modalState.profileId) &&
      typeof api.inspectProfileDiskUsage === "function",
  });

  const effectiveStatus =
    (modalState.profileId ? liveStatuses[modalState.profileId] : undefined) ??
    profileStatus;
  const isRunning =
    effectiveStatus !== "idle" && effectiveStatus !== "crashed";

  React.useEffect(() => {
    if (modalState.open) {
      setFilePath("");
      // Encrypt and skip_cache checkboxes MUST be checked by default in export mode.
      setEncrypt(true);
      setPassword("");
      setConfirmPassword("");
      setShowPassword(false);
      setIncludeAccounts(true);
      setIncludeExtensions(true);
      setSkipCache(true);
      setIncludeCookieSnapshot(false);
      setSubmitting(false);
      setErrorMessage(null);
      setPasswordError(false);
      setExportSummary(null);
      setImportSummary(null);
    }
  }, [modalState.open, modalState.mode, modalState.profileId]);

  if (!modalState.open) {
    return null;
  }

  const displayName = modalState.profileName || modalState.profileId || "";
  const diskUsage = diskUsageQuery.data ?? null;
  const estimatedBytes = diskUsage
    ? skipCache
      ? diskUsage.state_bytes
      : diskUsage.total_bytes
    : null;
  const estimatedEntries = diskUsage
    ? skipCache
      ? diskUsage.estimated_entries_without_cache
      : diskUsage.estimated_entries_with_cache
    : null;
  const exceedsEntryLimit =
    estimatedEntries !== null &&
    estimatedEntries > MAX_RECOMMENDED_ARCHIVE_ENTRIES;

  const handleBrowse = async () => {
    if (isExport) {
      const safeName = sanitizeExportFilename(displayName || "profile");
      const picked = await pickSaveFile({
        title: t("archive.exportTitle"),
        defaultPath: `${safeName}.${ext}`,
        filters: [{ name: `Profile Archive (.${ext})`, extensions: [ext] }],
      });
      if (picked) {
        setFilePath(picked);
        setErrorMessage(null);
      }
    } else {
      const picked = await pickOpenFile({
        title: t("archive.importTitle"),
        filters: [{ name: `Profile Archive (.${ext})`, extensions: [ext] }],
      });
      if (picked) {
        setFilePath(picked);
        setErrorMessage(null);
        setPasswordError(false);
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setErrorMessage(null);
    setPasswordError(false);

    const trimmedPath = filePath.trim();
    if (!trimmedPath) {
      setErrorMessage(
        isExport
          ? t("archive.outputPathPlaceholder")
          : t("archive.inputPathPlaceholder")
      );
      return;
    }

    if (isExport) {
      if (!modalState.profileId || isRunning) {
        return;
      }
      if (encrypt) {
        if (!password) {
          setPasswordError(true);
          setErrorMessage(t("archive.passwordRequired"));
          return;
        }
        if (password !== confirmPassword) {
          setPasswordError(true);
          setErrorMessage(t("archive.passwordMismatch"));
          return;
        }
      }

      setSubmitting(true);
      try {
        const res = await api.exportProfileArchive(
          modalState.profileId,
          trimmedPath,
          encrypt ? password : null,
          {
            include_accounts: includeAccounts,
            include_extensions: includeExtensions,
            skip_cache: skipCache,
            include_cookie_snapshot: isChromium ? includeCookieSnapshot : false,
          }
        );
        setExportSummary(res);
        pushToast({
          message: t("archive.exportSuccess", {
            size: formatBytes(res.size_bytes),
          }),
          tone: "success",
        });
      } catch (err) {
        setErrorMessage(formatAppError(t, err));
      } finally {
        setSubmitting(false);
      }
      return;
    }

    // Import mode
    setSubmitting(true);
    try {
      const res = await api.importProfileArchive(
        trimmedPath,
        password.length > 0 ? password : null
      );
      setImportSummary(res);
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
      void queryClient.invalidateQueries({ queryKey: queryKeys.tags });
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.storageUsage });
      pushToast({
        message: t("archive.importSuccess", { name: res.profile.name }),
        tone: "success",
      });
    } catch (err) {
      const msg = formatAppError(t, err);
      setErrorMessage(msg);
      if (isArchivePasswordError(err)) {
        setPasswordError(true);
        setTimeout(() => {
          importPasswordRef.current?.focus();
        }, 0);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open={true}
      onOpenChange={(open) => {
        if (!open && !submitting) {
          closeModal();
        }
      }}
    >
      <DialogContent
        {...(isExport && displayName ? {} : { "aria-describedby": undefined })}
        className="max-w-[496px]"
        closeLabel={t("common.close")}
        data-testid={isExport ? "export-archive-modal" : "import-archive-modal"}
      >
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <DialogHeader>
            <div className="flex items-center gap-2">
              <Archive className="h-4 w-4 text-text-secondary" />
              <DialogTitle>
                {isExport ? t("archive.exportTitle") : t("archive.importTitle")}
              </DialogTitle>
            </div>
            {isExport && displayName && (
              <DialogDescription>
                {t("archive.profileSummary", { name: displayName })}
              </DialogDescription>
            )}
          </DialogHeader>

          <DialogBody className="space-y-4">
            {work && !isExport && !importSummary && !submitting && <Button type="button" onClick={() => {closeModal();work.open("migration")}}>{t("work.migrateFile")}</Button>}
            {isExport && isRunning && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] text-status-danger"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{t("archive.runningBlocked")}</span>
              </div>
            )}

            {/* Path input + Browse */}
            <div className="space-y-1.5">
              <label
                htmlFor="archive-file-path"
                className="block text-[12px] font-medium text-text-primary"
              >
                {isExport ? t("archive.outputPath") : t("archive.inputPath")}
              </label>
              <PathInput
                id="archive-file-path"
                value={filePath}
                onChange={(e) => {
                  setFilePath(e.target.value);
                  setErrorMessage(null);
                }}
                placeholder={
                  isExport
                    ? t("archive.outputPathPlaceholder")
                    : t("archive.inputPathPlaceholder")
                }
                disabled={submitting || (isExport && isRunning)}
                onBrowse={handleBrowse}
              />
            </div>

            {isExport ? (
              <>
                {/* Encryption toggle (CHECKED BY DEFAULT) */}
                <div className="space-y-3 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/50 p-3">
                  <label
                    htmlFor="archive-encrypt-checkbox"
                    className="flex cursor-pointer items-center gap-2.5 text-[12px] font-medium text-text-primary"
                  >
                    <input
                      id="archive-encrypt-checkbox"
                      type="checkbox"
                      checked={encrypt}
                      disabled={isRunning}
                      onChange={(e) => {
                        setEncrypt(e.target.checked);
                        setPasswordError(false);
                        setErrorMessage(null);
                      }}
                      className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                    />
                    <Lock className="h-3.5 w-3.5 text-text-secondary" />
                    <span>{t("archive.encryptByDefault")}</span>
                  </label>

                  {encrypt && (
                    <div className="space-y-2.5 pt-1">
                      <div className="space-y-1">
                        <label
                          htmlFor="archive-export-password"
                          className="block text-[12px] text-text-secondary"
                        >
                          {t("archive.password")}
                        </label>
                        <div className="relative">
                          <Input
                            id="archive-export-password"
                            type={showPassword ? "text" : "password"}
                            value={password}
                            error={passwordError}
                            disabled={isRunning}
                            onChange={(e) => {
                              setPassword(e.target.value);
                              setPasswordError(false);
                            }}
                            placeholder={t("archive.passwordPlaceholder")}
                            className="pr-8"
                          />
                          <button
                            type="button"
                            aria-label={
                              showPassword
                                ? t("common.hidePassword")
                                : t("common.showPassword")
                            }
                            onClick={() => setShowPassword((v) => !v)}
                            className="absolute right-2 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary"
                          >
                            {showPassword ? (
                              <EyeOff className="h-3.5 w-3.5" />
                            ) : (
                              <Eye className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                      </div>

                      <div className="space-y-1">
                        <label
                          htmlFor="archive-export-confirm"
                          className="block text-[12px] text-text-secondary"
                        >
                          {t("archive.confirmPassword")}
                        </label>
                        <Input
                          id="archive-export-confirm"
                          type={showPassword ? "text" : "password"}
                          value={confirmPassword}
                          error={passwordError}
                          disabled={isRunning}
                          onChange={(e) => {
                            setConfirmPassword(e.target.value);
                            setPasswordError(false);
                          }}
                          placeholder={t("archive.confirmPasswordPlaceholder")}
                        />
                      </div>
                    </div>
                  )}
                </div>

                {/* Export include & cache options */}
                <div className="space-y-2.5">
                  <div className="space-y-1">
                    <label
                      htmlFor="archive-skip-cache-checkbox"
                      className="flex cursor-pointer items-center gap-2.5 text-[12px] font-medium text-text-primary"
                    >
                      <input
                        id="archive-skip-cache-checkbox"
                        data-testid="archive-skip-cache-checkbox"
                        type="checkbox"
                        checked={skipCache}
                        disabled={isRunning}
                        onChange={(e) => setSkipCache(e.target.checked)}
                        className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                      />
                      <span>{t("archive.skipCache")}</span>
                    </label>
                    <p className="pl-6 text-[11px] leading-[1.6] text-text-muted">
                      {t("archive.skipCacheDesc")}
                    </p>
                  </div>

                  {estimatedBytes !== null && estimatedEntries !== null && (
                    <div
                      data-testid="archive-estimate-banner"
                      className="flex items-center gap-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/60 px-3 py-2 text-[11.5px] tabular-nums text-text-secondary"
                    >
                      <HardDrive className="h-3.5 w-3.5 shrink-0 text-text-muted" />
                      <span>
                        {t("archive.estimateSummary", {
                          size: formatBytes(estimatedBytes),
                          entries: estimatedEntries.toLocaleString(),
                        })}
                      </span>
                    </div>
                  )}

                  {exceedsEntryLimit && estimatedEntries !== null && (
                    <div
                      role="alert"
                      data-testid="archive-entry-limit-warning"
                      className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[11.5px] leading-[1.6] text-status-danger"
                    >
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span>
                        {t("archive.entryLimitWarning", {
                          entries: estimatedEntries.toLocaleString(),
                        })}
                      </span>
                    </div>
                  )}

                  {isChromium && (
                    <div className="space-y-1 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/40 p-2.5">
                      <label
                        htmlFor="archive-cookie-snapshot-checkbox"
                        className="flex cursor-pointer items-center gap-2.5 text-[12px] font-medium text-text-primary"
                      >
                        <input
                          id="archive-cookie-snapshot-checkbox"
                          data-testid="archive-cookie-snapshot-checkbox"
                          type="checkbox"
                          checked={includeCookieSnapshot}
                          disabled={isRunning}
                          onChange={(e) =>
                            setIncludeCookieSnapshot(e.target.checked)
                          }
                          className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                        />
                        <span>{t("archive.includeCookieSnapshot")}</span>
                      </label>
                      <p className="pl-6 text-[11px] leading-[1.6] text-text-muted">
                        {t("archive.includeCookieSnapshotDesc")}
                      </p>
                    </div>
                  )}

                  <label className="flex cursor-pointer items-center gap-2.5 text-[12px] text-text-primary">
                    <input
                      type="checkbox"
                      checked={includeAccounts}
                      disabled={isRunning}
                      onChange={(e) => setIncludeAccounts(e.target.checked)}
                      className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                    />
                    <span>{t("archive.includeAccounts")}</span>
                  </label>
                  <label className="flex cursor-pointer items-center gap-2.5 text-[12px] text-text-primary">
                    <input
                      type="checkbox"
                      checked={includeExtensions}
                      disabled={isRunning}
                      onChange={(e) => setIncludeExtensions(e.target.checked)}
                      className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                    />
                    <span>{t("archive.includeExtensions")}</span>
                  </label>
                </div>
              </>
            ) : (
              /* Import optional password */
              <div className="space-y-1.5">
                <label
                  htmlFor="archive-import-password"
                  className="block text-[12px] font-medium text-text-primary"
                >
                  {t("archive.password")}{" "}
                  <span className="font-normal text-text-muted">
                    ({t("common.optional")})
                  </span>
                </label>
                <div className="relative">
                  <Input
                    ref={importPasswordRef}
                    id="archive-import-password"
                    type={showPassword ? "text" : "password"}
                    value={password}
                    error={passwordError}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      setPasswordError(false);
                    }}
                    placeholder={t("archive.passwordPlaceholder")}
                    className="pr-8"
                  />
                  <button
                    type="button"
                    aria-label={
                      showPassword
                        ? t("common.hidePassword")
                        : t("common.showPassword")
                    }
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary"
                  >
                    {showPassword ? (
                      <EyeOff className="h-3.5 w-3.5" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
              </div>
            )}

            {errorMessage && (
              <div
                role="alert"
                className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] text-status-danger"
              >
                {errorMessage}
              </div>
            )}

            {exportSummary && (
              <div className="space-y-1 rounded-[var(--radius-md)] border border-status-ok-border bg-status-ok-bg px-3 py-2.5 text-[12px]">
                <div className="flex items-center gap-1.5 font-medium text-status-ok">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  <span>
                    {t("archive.exportSuccess", {
                      size: formatBytes(exportSummary.size_bytes),
                    })}
                  </span>
                </div>
                <div className="truncate font-mono text-[11px] tabular-nums text-text-secondary">
                  {exportSummary.dest_path}
                </div>
              </div>
            )}

            {importSummary && (
              <div className="space-y-2">
                <div className="space-y-1 rounded-[var(--radius-md)] border border-status-ok-border bg-status-ok-bg px-3 py-2.5 text-[12px]">
                  <div className="flex items-center gap-1.5 font-medium text-status-ok">
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                    <span>
                      {t("archive.importSuccess", {
                        name: importSummary.profile.name,
                      })}
                    </span>
                  </div>
                  <div className="text-[11px] tabular-nums text-text-secondary">
                    {t("archive.importStats", {
                      accounts: importSummary.accounts_imported,
                      extensions: importSummary.extensions_bound,
                    })}
                  </div>
                  {importSummary.cookie_snapshot_restored && (
                    <div
                      data-testid="archive-cookie-snapshot-restored"
                      className="text-[11px] font-medium text-status-ok"
                    >
                      {t("archive.cookieSnapshotRestored")}
                    </div>
                  )}
                </div>

                {importSummary.cookie_snapshot_warning && (
                  <div
                    role="alert"
                    data-testid="archive-cookie-snapshot-warning"
                    className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-3 py-2 text-[12px] text-status-warn"
                  >
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>
                      {formatCookieSnapshotWarning(
                        t,
                        importSummary.cookie_snapshot_warning
                      )}
                    </span>
                  </div>
                )}

                {importSummary.missing_extensions.length > 0 && (
                  <div className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-3 py-2 text-[12px] text-status-warn">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>
                      {t("archive.missingExtensionsWarning", {
                        count: importSummary.missing_extensions.length,
                        names: importSummary.missing_extensions
                          .map((item) => `${item.name} (${item.version})`)
                          .join(", "),
                      })}
                    </span>
                  </div>
                )}
              </div>
            )}
          </DialogBody>

          <DialogFooter>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={submitting}
              onClick={closeModal}
            >
              {t("common.close")}
            </Button>
            {isExport ? (
              <Button
                type="submit"
                variant="primary"
                size="sm"
                loading={submitting}
                disabled={isRunning || !filePath.trim()}
              >
                {t("archive.exportBtn")}
              </Button>
            ) : (
              <Button
                type="submit"
                variant="primary"
                size="sm"
                loading={submitting}
                disabled={!filePath.trim()}
              >
                {t("archive.importBtn")}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
