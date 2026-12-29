import * as React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cookie,
  Copy,
  Download,
  Info,
  Upload,
} from "lucide-react";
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
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
} from "@/components/ui";
import {
  api,
  type CookieFormat,
  type CookieImportMode,
  type CookieImportStats,
  type EngineKind,
  type ProfileRuntimeStatus,
} from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { downloadBlobFile, writeClipboardText } from "@/lib/platform";
import { useUiStore } from "@/stores/uiStore";

// eslint-disable-next-line no-control-regex
const UNSAFE_FILENAME_CHARS = /[<>:"/\\|?*\x00-\x1f]+/g;

function sanitizeCookieFilename(raw: string): string {
  const cleaned = raw
    .replace(UNSAFE_FILENAME_CHARS, "_")
    .trim()
    .replace(/[. ]+$/g, "");
  if (!cleaned || cleaned === "." || cleaned === ".." || /^_+$/.test(cleaned)) {
    return "profile";
  }
  return cleaned;
}

export interface CookieModalProps {
  profileStatus?: ProfileRuntimeStatus;
  engineKind?: EngineKind;
  cdpEnabled?: boolean;
}

// A profile switch (including close/reopen) starts a fresh modal session before
// painting; local state and pending responses can never be inherited by another.
export function CookieModal(props: CookieModalProps) {
  const profileId = useUiStore((s) => s.cookieModalProfileId);
  return profileId ? <CookieSession key={profileId} profileId={profileId} {...props} /> : null;
}

function CookieSession({
  profileId,
  profileStatus = "idle",
  engineKind = "camoufox",
  cdpEnabled = false,
}: CookieModalProps & { profileId: string }) {
  const { t } = useTranslation();

  const profileName = useUiStore((s) => s.cookieModalProfileName);
  const closeCookieModal = useUiStore((s) => s.closeCookieModal);
  const liveStatuses = useUiStore((s) => s.liveStatuses);
  const pushToast = useUiStore((s) => s.pushToast);

  const [activeTab, setActiveTab] = React.useState<"import" | "export">("import");

  // Import state
  const [importFormat, setImportFormat] = React.useState<CookieFormat>("json");
  const [importMode, setImportMode] = React.useState<CookieImportMode>("merge");
  const [importContent, setImportContent] = React.useState("");
  const [isDragging, setIsDragging] = React.useState(false);
  const [importError, setImportError] = React.useState<string | null>(null);
  const [importStats, setImportStats] = React.useState<CookieImportStats | null>(
    null
  );

  // Export state
  const [exportFormat, setExportFormat] = React.useState<CookieFormat>("json");
  const [exportError, setExportError] = React.useState<string | null>(null);
  const [exportResult, setExportResult] = React.useState<{
    profileId: string; format: CookieFormat; content: string;
  } | null>(null);
  const visibleExport = exportResult?.profileId === profileId && exportResult.format === exportFormat
    ? exportResult : null;
  const exportedContent = visibleExport?.content ?? null;

  type Operation = "file" | "import" | "export";
  const [operation, setOperation] = React.useState<Operation | null>(null);
  const requestRef = React.useRef<symbol | null>(null);
  const busy = operation !== null;
  const importing = operation === "import";
  const exporting = operation === "export";
  const begin = (kind: Operation) => {
    if (requestRef.current || useUiStore.getState().cookieModalProfileId !== profileId) return null;
    const id = Symbol(kind);
    requestRef.current = id;
    setOperation(kind);
    return id;
  };
  const isCurrent = (id: symbol) =>
    requestRef.current === id && useUiStore.getState().cookieModalProfileId === profileId;
  const finish = (id: symbol) => {
    if (!isCurrent(id)) return;
    requestRef.current = null;
    setOperation(null);
  };
  React.useLayoutEffect(() => () => { requestRef.current = null; }, []);
  const requestClose = () => {
    if (!requestRef.current && useUiStore.getState().cookieModalProfileId === profileId) closeCookieModal();
  };

  const fileInputRef = React.useRef<HTMLInputElement | null>(null);

  const effectiveStatus =
    (profileId ? liveStatuses[profileId] : undefined) ?? profileStatus;
  const isChromium = engineKind === "chromium";
  const isIdle = effectiveStatus === "idle" || effectiveStatus === "crashed";
  const isRunning = effectiveStatus === "running";
  const canSyncCookies = isChromium
    ? isIdle || (isRunning && cdpEnabled)
    : isIdle;
  const dropzoneDisabled = !canSyncCookies || busy;
  const displayName = profileName || profileId;

  const loadCookieFile = async (file: File) => {
    if (!canSyncCookies) return;
    const id = begin("file");
    if (!id) return;
    try {
      const text = await file.text();
      if (!isCurrent(id)) return;
      const lower = file.name.toLowerCase();
      if (lower.endsWith(".txt")) setImportFormat("netscape");
      else if (lower.endsWith(".json")) setImportFormat("json");
      setImportContent(text);
      setImportError(null);
      setImportStats(null);
    } catch (err) {
      if (isCurrent(id)) setImportError(formatAppError(t, err));
    } finally {
      finish(id);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    if (dropzoneDisabled) {
      return;
    }
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void loadCookieFile(file);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      void loadCookieFile(file);
    }
    e.target.value = "";
  };

  const handleImport = async () => {
    if (!canSyncCookies || !importContent.trim()) return;
    const id = begin("import");
    if (!id) return;
    setImportError(null);
    setImportStats(null);
    try {
      const stats = await api.importProfileCookies(
        profileId,
        importFormat,
        importMode,
        importContent
      );
      if (isCurrent(id)) {
        setImportStats(stats);
        setExportResult(null);
      }
    } catch (err) {
      if (isCurrent(id)) setImportError(formatAppError(t, err));
    } finally {
      finish(id);
    }
  };

  const handleExport = async () => {
    if (!canSyncCookies) return;
    const id = begin("export");
    if (!id) return;
    setExportResult(null);
    setExportError(null);
    try {
      const content = await api.exportProfileCookies(profileId, exportFormat);
      if (isCurrent(id)) setExportResult({ profileId, format: exportFormat, content });
    } catch (err) {
      if (isCurrent(id)) setExportError(formatAppError(t, err));
    } finally {
      finish(id);
    }
  };

  const handleCopyExport = async () => {
    if (!visibleExport || useUiStore.getState().cookieModalProfileId !== visibleExport.profileId) return;
    const ok = await writeClipboardText(visibleExport.content);
    if (useUiStore.getState().cookieModalProfileId !== visibleExport.profileId) return;
    pushToast({
      message: ok ? t("common.copied") : t("common.clipboardFailed"),
      tone: ok ? "success" : "danger",
      durationMs: ok ? 1800 : 4000,
    });
  };

  const handleSaveExportFile = () => {
    if (!visibleExport || useUiStore.getState().cookieModalProfileId !== visibleExport.profileId) return;
    const ext = visibleExport.format === "json" ? "json" : "txt";
    const safeName = sanitizeCookieFilename(displayName);
    const defaultName = `${safeName}-cookies.${ext}`;
    const mime =
      visibleExport.format === "json"
        ? "application/json;charset=utf-8"
        : "text/plain;charset=utf-8";
    if (downloadBlobFile(defaultName, visibleExport.content, mime)) {
      pushToast({
        message: t("cookies.savedFileToast"),
        tone: "success",
      });
    }
  };

  const isEmptyExport =
    exportedContent !== null &&
    (exportedContent.trim() === "" || exportedContent.trim() === "[]");

  const renderStatusBanner = (includeTestId: boolean) => {
    if (isChromium) {
      if (isRunning && cdpEnabled) {
        return (
          <div
            data-testid={includeTestId ? "cookie-chromium-live-cdp-hint" : undefined}
            className="flex items-start gap-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle px-3 py-2 text-[12px] leading-[1.6] text-text-secondary"
          >
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
            <span>{t("cookies.chromiumLiveCdpHint")}</span>
          </div>
        );
      }
      if (isIdle) {
        return (
          <div
            data-testid={includeTestId ? "cookie-chromium-idle-hint" : undefined}
            className="flex items-start gap-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle px-3 py-2 text-[12px] leading-[1.6] text-text-secondary"
          >
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
            <span>{t("cookies.chromiumIdleHeadlessHint")}</span>
          </div>
        );
      }
      return (
        <div
          role="alert"
          data-testid={includeTestId ? "cookie-idle-warning" : undefined}
          className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2.5 text-[12px] leading-[1.6] text-status-danger"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div className="space-y-1">
            <div className="font-medium">
              {t("cookies.chromiumRunningNoCdpTitle", { name: displayName })}
            </div>
            <div className="text-[11px] opacity-90">
              {t("cookies.chromiumRunningNoCdpWarning")}
            </div>
          </div>
        </div>
      );
    }

    if (!isIdle) {
      return (
        <div
          role="alert"
          data-testid={includeTestId ? "cookie-idle-warning" : undefined}
          className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2.5 text-[12px] leading-[1.6] text-status-danger"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div className="space-y-1">
            <div className="font-medium">
              {t("errors.PROFILE_MUST_BE_IDLE_FOR_COOKIES", {
                profile_id: displayName,
              })}
            </div>
            <div className="text-[11px] opacity-90">
              {t("cookies.mustBeIdleWarning")}
            </div>
          </div>
        </div>
      );
    }

    return null;
  };

  return (
    <Dialog
      open={true}
      onOpenChange={(open) => {
        if (!open) requestClose();
      }}
    >
      <DialogContent
        aria-describedby={undefined}
        className="h-[552px] max-w-[540px]"
        closeLabel={t("common.close")}
        data-testid="cookie-modal"
      >
        <DialogHeader>
          <div className="flex items-center gap-2">
            <Cookie className="h-4 w-4 text-text-secondary" />
            <DialogTitle>{t("cookies.title", { name: displayName })}</DialogTitle>
            <Badge variant={isChromium ? "accent" : "neutral"} className="text-[10px]">
              {isChromium ? t("engines.chromium") : t("engines.camoufox")}
            </Badge>
          </div>
        </DialogHeader>

        <Tabs
          value={activeTab}
          onValueChange={(val) => {
            if (!requestRef.current) setActiveTab(val as "import" | "export");
          }}
          className="flex min-h-0 flex-1 flex-col"
        >
          <div className="px-5 pt-3 pb-1">
            <TabsList>
              <TabsTrigger value="import" disabled={busy}>{t("cookies.tabs.import")}</TabsTrigger>
              <TabsTrigger value="export" disabled={busy}>{t("cookies.tabs.export")}</TabsTrigger>
            </TabsList>
          </div>

          {/* IMPORT TAB */}
          <TabsContent
            value="import"
            className="flex min-h-0 flex-1 flex-col"
          >
            <DialogBody className="flex flex-col gap-4 [scrollbar-gutter:stable] [&>*]:shrink-0">
              {renderStatusBanner(true)}

              <div className="grid grid-cols-2 gap-4">
                <fieldset className="space-y-1.5" disabled={busy}>
                  <legend className="text-[12px] font-medium text-text-primary">
                    {t("cookies.formatLabel")}
                  </legend>
                  <div className="space-y-1.5">
                    {(["json", "netscape"] as const).map((fmt) => (
                      <label
                        key={fmt}
                        className="flex cursor-pointer items-center gap-2 text-[12px] text-text-primary"
                      >
                        <input
                          type="radio"
                          name="cookie-import-format"
                          value={fmt}
                          checked={importFormat === fmt}
                          onChange={() => {
                            setImportFormat(fmt);
                            setImportError(null);
                            setImportStats(null);
                          }}
                          className="accent-accent"
                        />
                        <span>{t(`cookies.format.${fmt}`)}</span>
                      </label>
                    ))}
                  </div>
                </fieldset>

                <fieldset className="space-y-1.5" disabled={busy}>
                  <legend className="text-[12px] font-medium text-text-primary">
                    {t("cookies.modeLabel")}
                  </legend>
                  <div className="space-y-1.5">
                    {(["merge", "replace"] as const).map((mode) => (
                      <label
                        key={mode}
                        className="flex cursor-pointer items-center gap-2 text-[12px] text-text-primary"
                      >
                        <input
                          type="radio"
                          name="cookie-import-mode"
                          value={mode}
                          checked={importMode === mode}
                          onChange={() => {
                            setImportMode(mode);
                            setImportError(null);
                            setImportStats(null);
                          }}
                          className="accent-accent"
                        />
                        <span>{t(`cookies.mode.${mode}`)}</span>
                      </label>
                    ))}
                  </div>
                </fieldset>
              </div>

              {importMode === "replace" && !isChromium && (
                <div className="flex items-center gap-2 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-3 py-2 text-[11px] text-status-warn">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>{t("cookies.replaceNote")}</span>
                </div>
              )}

              {/* File dropzone */}
              <div
                role="button"
                tabIndex={dropzoneDisabled ? -1 : 0}
                aria-disabled={dropzoneDisabled || undefined}
                data-testid="cookie-dropzone"
                onClick={() => {
                  if (!dropzoneDisabled) {
                    fileInputRef.current?.click();
                  }
                }}
                onKeyDown={(e) => {
                  if (dropzoneDisabled) return;
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  if (!dropzoneDisabled) {
                    setIsDragging(true);
                  }
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                className={cn(
                  "flex items-center justify-center gap-2 rounded-[var(--radius-md)] border border-dashed px-3 py-3 text-[12px] transition-colors",
                  dropzoneDisabled
                    ? "cursor-not-allowed border-border-hairline bg-bg-surface-subtle/40 text-text-muted opacity-50"
                    : isDragging
                      ? "cursor-pointer border-accent bg-accent-subtle text-accent-text"
                      : "cursor-pointer border-border-strong bg-bg-surface-subtle/60 text-text-secondary hover:bg-bg-surface-hover"
                )}
              >
                <Upload className="h-3.5 w-3.5 shrink-0" />
                <span>{t("cookies.dropHint")}</span>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".json,.txt,application/json,text/plain"
                  disabled={dropzoneDisabled}
                  onChange={handleFileChange}
                  className="hidden"
                />
              </div>

              <Textarea
                mono
                rows={7}
                className="grow"
                value={importContent}
                onChange={(e) => {
                  setImportContent(e.target.value);
                  setImportError(null);
                  setImportStats(null);
                }}
                placeholder={t("cookies.pastePlaceholder")}
                disabled={!canSyncCookies || busy}
              />

              {importError && (
                <div
                  role="alert"
                  className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] text-status-danger"
                >
                  {importError}
                </div>
              )}

              {importStats && (
                <div
                  data-testid="cookie-import-stats"
                  className="flex flex-wrap items-center gap-2 rounded-[var(--radius-md)] border border-status-ok-border bg-status-ok-bg px-3 py-2 text-[12px] text-text-primary"
                >
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-status-ok" />
                  <Badge variant="ok" className="tabular-nums">
                    {t("cookies.stats.added", { count: importStats.added })}
                  </Badge>
                  <Badge variant="accent" className="tabular-nums">
                    {t("cookies.stats.updated", { count: importStats.updated })}
                  </Badge>
                  <Badge variant="neutral" className="tabular-nums">
                    {t("cookies.stats.skipped", { count: importStats.skipped })}
                  </Badge>
                </div>
              )}
            </DialogBody>

            <DialogFooter>
              <Button
                variant="secondary"
                size="sm"
                disabled={busy}
                onClick={requestClose}
              >
                {t("common.close")}
              </Button>
              <Button
                variant="primary"
                size="sm"
                loading={importing}
                disabled={!canSyncCookies || busy || !importContent.trim()}
                onClick={() => void handleImport()}
              >
                {t("cookies.importBtn")}
              </Button>
            </DialogFooter>
          </TabsContent>

          {/* EXPORT TAB */}
          <TabsContent
            value="export"
            className="flex min-h-0 flex-1 flex-col"
          >
            <DialogBody className="flex flex-col gap-4 [scrollbar-gutter:stable] [&>*]:shrink-0">
              {renderStatusBanner(false)}

              <div className="grid grid-cols-2 gap-4">
                <fieldset className="space-y-1.5" disabled={busy}>
                  <legend className="text-[12px] font-medium text-text-primary">
                    {t("cookies.formatLabel")}
                  </legend>
                  <div className="space-y-1.5">
                    {(["json", "netscape"] as const).map((fmt) => (
                      <label
                        key={fmt}
                        className="flex cursor-pointer items-center gap-2 text-[12px] text-text-primary"
                      >
                        <input
                          type="radio"
                          name="cookie-export-format"
                          value={fmt}
                          checked={exportFormat === fmt}
                          onChange={() => {
                            setExportFormat(fmt);
                            setExportResult(null);
                            setExportError(null);
                          }}
                          className="accent-accent"
                        />
                        <span>{t(`cookies.format.${fmt}`)}</span>
                      </label>
                    ))}
                  </div>
                </fieldset>
              </div>

              {exportError && (
                <div
                  role="alert"
                  className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] text-status-danger"
                >
                  {exportError}
                </div>
              )}

              {exportedContent === null && !exportError && (
                <div className="flex min-h-28 grow items-center justify-center rounded-[var(--radius-md)] bg-[var(--tint-subtle)] px-6 text-center text-[12px] leading-[1.6] text-text-muted">
                  {t("cookies.exportPlaceholder")}
                </div>
              )}
              {exportedContent !== null &&
                (isEmptyExport ? (
                  <div className="rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle px-3 py-6 text-center text-[12px] text-text-muted">
                    {t("cookies.noCookiesExported")}
                  </div>
                ) : (
                  <div className="flex grow flex-col gap-2">
                    <Textarea
                      mono
                      readOnly
                      rows={8}
                      value={exportedContent}
                      className="grow bg-bg-surface-subtle"
                    />
                    <div className="flex items-center justify-end gap-2">
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() => void handleCopyExport()}
                      >
                        <Copy className="h-3.5 w-3.5" />
                        {t("cookies.copyCookies")}
                      </Button>
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={handleSaveExportFile}
                      >
                        <Download className="h-3.5 w-3.5" />
                        {t("cookies.saveFile")}
                      </Button>
                    </div>
                  </div>
                ))}
            </DialogBody>

            <DialogFooter>
              <Button
                variant="secondary"
                size="sm"
                disabled={busy}
                onClick={requestClose}
              >
                {t("common.close")}
              </Button>
              <Button
                variant="primary"
                size="sm"
                loading={exporting}
                disabled={!canSyncCookies || busy}
                onClick={() => void handleExport()}
              >
                {t("cookies.exportBtn")}
              </Button>
            </DialogFooter>
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}
