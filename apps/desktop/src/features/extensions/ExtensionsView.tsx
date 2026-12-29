import { LoadingStatus } from "@/components/ui/LoadingStatus";
import { DistinctName } from "@/components/ui/DistinctName";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  Copy,
  FolderInput,
  FolderOpen,
  Package,
  Plus,
  Puzzle,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  ConfirmDialog,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  PathInput,
  SegmentedChoice,
  Switch,
} from "@/components/ui";
import {
  api,
  type AppBootstrap,
  type EngineKind,
  type ExtensionIntegrityState,
  type ExtensionIntegrityStatus,
  type ExtensionRecord,
  type KernelRecord,
} from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import {
  pickDirectory,
  pickOpenFile,
  writeClipboardText,
} from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useScrollFade } from "@/lib/useScrollFade";
import { useUiStore } from "@/stores/uiStore";

export interface ExtensionsViewProps {
  activeKernel?: KernelRecord | null;
  dataRoot?: string | null;
}

const XPI_FILE_FILTERS = [{ name: "Firefox Extension", extensions: ["xpi"] }];
const CHROMIUM_EXT_FILTERS = [
  { name: "Chromium Extension Package", extensions: ["zip", "crx"] },
];

type ExtensionEngineFilter = "all" | EngineKind;

function extEngine(ext: ExtensionRecord): EngineKind {
  return ext.engine_kind === "chromium" ? "chromium" : "camoufox";
}

function integrityBadgeVariant(
  state: ExtensionIntegrityState
): "ok" | "danger" | "warn" | "neutral" {
  switch (state) {
    case "verified":
      return "ok";
    case "mismatch":
    case "missing":
    case "error":
      return "danger";
    case "unrecorded":
      return "warn";
  }
}

/**
 * Only permit CSP-approved image schemes (`data:image/` and `blob:`) matching
 * `tauri.conf.json` (`img-src 'self' data: blob:`). Relative filesystem paths
 * fall back cleanly to the crisp `<Puzzle />` icon without triggering CSP errors.
 */
function resolveExtensionIconSrc(iconRelPath: string | null): string | null {
  if (!iconRelPath) {
    return null;
  }
  const trimmed = iconRelPath.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.startsWith("data:image/") || trimmed.startsWith("blob:")) {
    return trimmed;
  }
  return null;
}

interface ExtensionIconProps {
  name: string;
  iconRelPath: string | null;
}

function ExtensionIcon({ name, iconRelPath }: ExtensionIconProps) {
  const [imgFailed, setImgFailed] = React.useState(false);
  const src = React.useMemo(
    () => resolveExtensionIconSrc(iconRelPath),
    [iconRelPath]
  );

  React.useEffect(() => {
    setImgFailed(false);
  }, [src]);

  if (src && !imgFailed) {
    return (
      <div className="flex h-7 w-7 shrink-0 items-center justify-center overflow-hidden rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle">
        <img
          src={src}
          alt={name}
          className="h-4 w-4 object-contain"
          onError={() => setImgFailed(true)}
        />
      </div>
    );
  }

  return (
    <div
      aria-hidden="true"
      className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle text-text-secondary"
    >
      <Puzzle className="h-3.5 w-3.5" />
    </div>
  );
}

export function ExtensionsView({
  activeKernel,
  dataRoot,
}: ExtensionsViewProps) {
  const { t } = useTranslation();
  const selectionPill = useSelectionPill();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const bootstrap = queryClient.getQueryData<AppBootstrap>(queryKeys.bootstrap);
  const resolvedDataRoot = dataRoot ?? bootstrap?.data_root ?? null;
  const resolvedKernel =
    activeKernel !== undefined ? activeKernel : bootstrap?.active_kernel;

  const [engineFilter, setEngineFilter] =
    React.useState<ExtensionEngineFilter>("all");
  const [pathModalOpen, setPathModalOpen] = React.useState(false);
  const [manualEngine, setManualEngine] =
    React.useState<EngineKind>("camoufox");
  const [manualPaths, setManualPaths] = React.useState({ camoufox: "", chromium: "" });
  const manualPath = manualPaths[manualEngine];
  const setManualPath = (value: string) => {
    setManualPaths((paths) => ({ ...paths, [manualEngine]: value }));
  };
  const [manualPathError, setManualPathError] = React.useState<string | null>(
    null
  );
  const [extensionToDelete, setExtensionToDelete] =
    React.useState<ExtensionRecord | null>(null);
  const [togglingId, setTogglingId] = React.useState<string | null>(null);
  const [togglingStrictId, setTogglingStrictId] = React.useState<string | null>(
    null
  );
  const [verifyingId, setVerifyingId] = React.useState<string | null>(null);
  const [trustingId, setTrustingId] = React.useState<string | null>(null);
  const [integrityById, setIntegrityById] = React.useState<
    Record<string, ExtensionIntegrityStatus>
  >({});

  const extensionsQuery = useQuery({
    queryKey: queryKeys.extensions,
    queryFn: () => api.listExtensions(),
  });

  const extensions = extensionsQuery.data ?? [];
  const filteredExtensions = React.useMemo(() => {
    if (engineFilter === "all") return extensions;
    return extensions.filter((ext) => extEngine(ext) === engineFilter);
  }, [engineFilter, extensions]);

  const importXpiMutation = useMutation({
    mutationFn: ({ xpiPath }: { xpiPath: string; source: "picker" | "manual" }) =>
      api.importExtensionXpi(xpiPath),
    onSuccess: (imported) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.extensions });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      setPathModalOpen(false);
      setManualPathError(null);
      pushToast({
        message: t("extensions.importedToast", { name: imported.name }),
        tone: "success",
      });
    },
    onError: (err, variables) => {
      const formatted = formatAppError(t, err);
      if (variables.source === "manual") {
        setManualPathError(formatted);
      } else {
        pushToast({ message: formatted, tone: "danger" });
      }
    },
  });

  const importChromiumMutation = useMutation({
    mutationFn: ({ path }: { path: string; source: "picker" | "manual" }) =>
      api.importChromiumExtension(path),
    onSuccess: (imported) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.extensions });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      setPathModalOpen(false);
      setManualPathError(null);
      pushToast({
        message: t("extensions.importedToast", { name: imported.name }),
        tone: "success",
      });
    },
    onError: (err, variables) => {
      const formatted = formatAppError(t, err);
      if (variables.source === "manual") {
        setManualPathError(formatted);
      } else {
        pushToast({ message: formatted, tone: "danger" });
      }
    },
  });

  const isImporting =
    importXpiMutation.isPending || importChromiumMutation.isPending;

  const toggleDefaultMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      api.setExtensionDefault(id, enabled),
    onMutate: async ({ id, enabled }) => {
      setTogglingId(id);
      await queryClient.cancelQueries({ queryKey: queryKeys.extensions });
      const previous = queryClient.getQueryData<ExtensionRecord[]>(
        queryKeys.extensions
      );
      queryClient.setQueryData<ExtensionRecord[] | undefined>(
        queryKeys.extensions,
        (current) =>
          current?.map((item) =>
            item.id === id ? { ...item, enabled_by_default: enabled } : item
          )
      );
      return { previous };
    },
    onSuccess: (updated) => {
      queryClient.setQueryData<ExtensionRecord[] | undefined>(
        queryKeys.extensions,
        (current) =>
          current?.map((item) => (item.id === updated.id ? updated : item))
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.extensions });
      pushToast({
        message: t("extensions.defaultUpdatedToast", { name: updated.name }),
        tone: "default",
      });
    },
    onError: (err, _vars, context) => {
      if (context?.previous !== undefined) {
        queryClient.setQueryData(queryKeys.extensions, context.previous);
      }
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    },
    onSettled: () => {
      setTogglingId(null);
    },
  });

  const toggleStrictMutation = useMutation({
    mutationFn: ({ id, strict }: { id: string; strict: boolean }) =>
      api.setExtensionStrictIntegrity(id, strict),
    onMutate: async ({ id, strict }) => {
      setTogglingStrictId(id);
      await queryClient.cancelQueries({ queryKey: queryKeys.extensions });
      const previous = queryClient.getQueryData<ExtensionRecord[]>(
        queryKeys.extensions
      );
      queryClient.setQueryData<ExtensionRecord[] | undefined>(
        queryKeys.extensions,
        (current) =>
          current?.map((item) =>
            item.id === id ? { ...item, strict_integrity: strict } : item
          )
      );
      return { previous };
    },
    onSuccess: (updated) => {
      queryClient.setQueryData<ExtensionRecord[] | undefined>(
        queryKeys.extensions,
        (current) =>
          current?.map((item) => (item.id === updated.id ? updated : item))
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.extensions });
      pushToast({
        message: t("extensions.strictIntegrityUpdatedToast", {
          name: updated.name,
        }),
        tone: "default",
      });
    },
    onError: (err, _vars, context) => {
      if (context?.previous !== undefined) {
        queryClient.setQueryData(queryKeys.extensions, context.previous);
      }
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    },
    onSettled: () => {
      setTogglingStrictId(null);
    },
  });

  const handleVerifyIntegrity = async (ext: ExtensionRecord) => {
    if (verifyingId) return;
    setVerifyingId(ext.id);
    try {
      const status = await api.verifyExtensionIntegrity(ext.id);
      setIntegrityById((prev) => ({ ...prev, [ext.id]: status }));
      const tone =
        status.state === "verified"
          ? "success"
          : status.state === "unrecorded"
            ? "warning"
            : "danger";
      pushToast({
        message: t(`extensions.integrityVerifyToast.${status.state}`, {
          name: ext.name,
          detail: status.detail ?? "unknown",
        }),
        tone,
        durationMs: status.state === "verified" ? 2500 : 5000,
      });
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      setVerifyingId(null);
    }
  };

  const handleTrustHash = async (ext: ExtensionRecord) => {
    if (trustingId) return;
    setTrustingId(ext.id);
    try {
      const updated = await api.trustExtensionHash(ext.id);
      queryClient.setQueryData<ExtensionRecord[] | undefined>(
        queryKeys.extensions,
        (current) =>
          current?.map((item) => (item.id === updated.id ? updated : item))
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.extensions });
      setIntegrityById((prev) => ({
        ...prev,
        [ext.id]: {
          extension_id: ext.id,
          state: "verified",
          expected_tree_sha256: updated.tree_sha256 ?? null,
          actual_tree_sha256: updated.tree_sha256 ?? null,
          xpi_sha256: updated.xpi_sha256 ?? null,
          strict_integrity: updated.strict_integrity ?? false,
          detail: null,
        },
      }));
      pushToast({
        message: t("extensions.trustedHashToast", { name: updated.name }),
        tone: "success",
      });
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      setTrustingId(null);
    }
  };

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteExtension(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.extensions });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      setExtensionToDelete(null);
      pushToast({
        message: t("extensions.deletedToast"),
        tone: "default",
      });
    },
    onError: (err) => {
      setExtensionToDelete(null);
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    },
  });

  const openManualPathModal = (engine: EngineKind = "camoufox") => {
    setManualEngine(engine);
    setManualPaths({ camoufox: "", chromium: "" });
    setManualPathError(null);
    setPathModalOpen(true);
  };

  const handleImportClick = async () => {
    if (isImporting) {
      return;
    }
    const selectedPath = await pickOpenFile({
      title: t("extensions.pathPromptTitle"),
      filters: XPI_FILE_FILTERS,
    });
    if (selectedPath) {
      importXpiMutation.mutate({ xpiPath: selectedPath, source: "picker" });
      return;
    }
    // Fallback for browser / Playwright environments without a native dialog or manual entry.
    openManualPathModal("camoufox");
  };

  const handleImportChromiumDir = async () => {
    if (isImporting) return;
    const picked = await pickDirectory({
      title: t("extensions.importChromiumDir"),
    });
    if (picked) {
      importChromiumMutation.mutate({ path: picked, source: "picker" });
      return;
    }
    openManualPathModal("chromium");
  };

  const handleImportChromiumArchive = async () => {
    if (isImporting) return;
    const picked = await pickOpenFile({
      title: t("extensions.importChromiumArchive"),
      filters: CHROMIUM_EXT_FILTERS,
    });
    if (picked) {
      importChromiumMutation.mutate({ path: picked, source: "picker" });
      return;
    }
    openManualPathModal("chromium");
  };

  const handleBrowseInModal = async () => {
    const selectedPath =
      manualEngine === "chromium"
        ? await pickOpenFile({
            title: t("extensions.chromiumPathPromptTitle"),
            filters: CHROMIUM_EXT_FILTERS,
          })
        : await pickOpenFile({
            title: t("extensions.pathPromptTitle"),
            filters: XPI_FILE_FILTERS,
          });
    if (selectedPath) {
      setManualPath(selectedPath);
      setManualPathError(null);
    }
  };

  const handleBrowseChromiumDirInModal = async () => {
    const selectedDir = await pickDirectory({
      title: t("extensions.importChromiumDir"),
    });
    if (selectedDir) {
      setManualPath(selectedDir);
      setManualPathError(null);
    }
  };

  const handleManualImportSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = manualPath.trim();
    if (!trimmed || isImporting) {
      return;
    }
    setManualPathError(null);
    if (manualEngine === "chromium") {
      importChromiumMutation.mutate({ path: trimmed, source: "manual" });
    } else {
      importXpiMutation.mutate({ xpiPath: trimmed, source: "manual" });
    }
  };

  const handleCopyHash = (hash: string) => {
    void writeClipboardText(hash).then(() => {
      pushToast({
        message: t("common.copied"),
        tone: "success",
        durationMs: 1800,
      });
    });
  };

  const extensionsPath = resolvedDataRoot
    ? `${resolvedDataRoot.replace(/[\\/]+$/, "")}/extensions/`
    : "<DATA_ROOT>/extensions/";
  const scrollFadeRef = useScrollFade<HTMLDivElement>();
  const hasBundledUbo =
    resolvedKernel === undefined ? true : Boolean(resolvedKernel?.ubo_rel_path);

  const renderImportActions = (location: "toolbar" | "empty") => {
    const prefix = location === "empty" ? "extensions-empty" : "extensions";
    return (
      <>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="secondary"
              size="toolbar"
              data-testid={`${prefix}-import-chromium-btn`}
              disabled={isImporting}
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{t("extensions.importChromium")}</span>
              <ChevronDown className="h-3 w-3 opacity-70" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem
              data-testid="extensions-import-chromium-archive"
              onSelect={() => void handleImportChromiumArchive()}
            >
              <Package className="h-3.5 w-3.5" />
              {t("extensions.importChromiumArchive")}
            </DropdownMenuItem>
            <DropdownMenuItem
              data-testid="extensions-import-chromium-dir"
              onSelect={() => void handleImportChromiumDir()}
            >
              <FolderOpen className="h-3.5 w-3.5" />
              {t("extensions.importChromiumDir")}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              data-testid="extensions-import-chromium-manual"
              onSelect={() => openManualPathModal("chromium")}
            >
              <FolderInput className="h-3.5 w-3.5" />
              {t("extensions.importChromiumManual")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        <Button
          variant="primary"
          size="toolbar"
          data-testid={`${prefix}-import-btn`}
          disabled={isImporting}
          loading={importXpiMutation.isPending}
          aria-label={importXpiMutation.isPending ? t("extensions.importing") : undefined}
          onClick={() => void handleImportClick()}
        >
          <Plus aria-hidden="true" className="h-3.5 w-3.5" />
          {t("extensions.importXpi")}
        </Button>
      </>
    );
  };

  return (
    <section
      aria-label={t("extensions.title")}
      data-testid="extensions-view"
      className="flex min-h-0 flex-1 flex-col overflow-hidden bg-bg-canvas"
    >
      {/* Main Scrollable Studio Canvas (matches Profiles & Proxies rhythm) */}
      <div
        ref={scrollFadeRef}
        className="cfm-scroll-fade flex min-h-0 flex-1 flex-col overflow-auto bg-bg-canvas [container:extensions/size]"
      >
        <PageBody>
          <PageHeader
            title={t("extensions.title")}
            summary={
              <>
                <span className="inline-flex items-center gap-1 text-[12px] tabular-nums text-text-muted">
                  {t("profiles.metrics.total")}
                  <strong
                    data-testid="extensions-count"
                    className="font-semibold text-text-primary"
                  >
                    {extensions.length}
                  </strong>
                </span>
                <span>{t("extensions.subtitle")}</span>
                <span
                  title={extensionsPath}
                  className="hidden min-w-0 max-w-[200px] truncate font-mono text-[10.5px] text-text-muted/85 @[840px]/extensions:inline"
                >
                  {extensionsPath}
                </span>
              </>
            }
          >
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="toolbar"
                className="w-(--control-toolbar) p-0"
                data-testid="extensions-manual-path-btn"
                aria-label={t("extensions.manualPath")}
                title={t("extensions.manualPath")}
                disabled={isImporting}
                onClick={() =>
                  openManualPathModal(engineFilter === "chromium" ? "chromium" : "camoufox")
                }
              >
                <FolderInput className="h-3.5 w-3.5" />
              </Button>

              {renderImportActions("toolbar")}
            </div>
          </PageHeader>

          {/* Engine Filter Capsule */}
          <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
            <div
              role="group"
              aria-label={t("profiles.filterEngine")}
              data-testid="extensions-engine-filter"
              className="inline-flex items-center cfm-segments"
            >
              {(
                [
                  { id: "all", label: t("extensions.filterAll") },
                  { id: "camoufox", label: t("extensions.filterFirefox") },
                  { id: "chromium", label: t("extensions.filterChromium") },
                ] as const
              ).map((opt) => {
                const active = engineFilter === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    aria-pressed={active}
                    data-testid={`extensions-filter-${opt.id}`}
                    onClick={() => setEngineFilter(opt.id)}
                    className={cn(
                      "relative isolate",
                      "inline-flex h-(--control-sm) items-center rounded-full px-3 text-[11.5px] transition-colors",
                      active
                        ? "font-medium text-text-primary"
                        : "font-medium text-text-secondary hover:text-text-primary"
                    )}
                  >
                    {active && selectionPill}
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-1 flex-col space-y-3.5">
            {/* Built-in uBlock Origin Status Strip (Firefox / Camoufox) */}
            {engineFilter !== "chromium" && (
              <div
                data-testid="extensions-ubo-strip"
                className="cfm-settings-card flex shrink-0 flex-wrap items-center justify-between gap-2.5 px-3.5 py-2.5"
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <div
                    aria-hidden="true"
                    className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[var(--radius-sm)] bg-status-ok-bg text-status-ok"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                  </div>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[12.5px] font-medium leading-4 text-text-primary">
                        {t("profileDrawer.fields.uboEnabled")}
                      </span>
                      <Badge variant={hasBundledUbo ? "ok" : "neutral"}>
                        {t("settings.kernels.uboBundled")}
                      </Badge>
                    </div>
                    <p className="mt-1 text-[11.5px] leading-[1.6] text-text-secondary">
                      {t("profileDrawer.fields.uboEnabledDesc")}
                    </p>
                  </div>
                </div>

                <div className="max-w-full shrink-0">
                  <Badge variant="neutral" className="max-w-full truncate">
                    {t("profileDrawer.editTitle")} {"→"}{" "}
                    {t("profileDrawer.tabs.extensions")}
                  </Badge>
                </div>
              </div>
            )}

            {/* Query States & Extensions Table */}
            {extensionsQuery.isLoading ? (
              <LoadingStatus />
            ) : extensionsQuery.isError ? (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3.5 py-2.5 text-[12.5px] text-status-danger">
                <div className="flex items-center gap-2">
                  <AlertCircle className="h-4 w-4 shrink-0" />
                  <span>{formatAppError(t, extensionsQuery.error)}</span>
                </div>
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => void extensionsQuery.refetch()}
                >
                  {t("common.retry")}
                </Button>
              </div>
            ) : filteredExtensions.length === 0 ? (
              <EmptyState
                illustration="extensions"
                className="flex-1 py-2"
                title={t("extensions.emptyTitle")}
                description={t("extensions.emptyDesc")}
                action={
                  <div className="flex flex-wrap items-center justify-center gap-2">
                    {renderImportActions("empty")}
                  </div>
                }
              />
            ) : (
              <div className="table-container min-w-0 overflow-x-auto">
                <table className="cfm-data-table w-full table-fixed text-left">
                  <thead>
                    <tr>
                      <th scope="col" className="px-3 py-1.5 font-medium">
                        {t("common.name")}
                      </th>
                      <th
                        scope="col"
                        className="w-[70px] px-2 py-1.5 font-medium lg:w-[80px]"
                      >
                        {t("extensions.version")}
                      </th>
                      <th
                        scope="col"
                        className="hidden px-2 py-1.5 font-medium md:table-cell md:w-[24%] lg:w-[26%]"
                      >
                        {t("extensions.integrityColumn")}
                      </th>
                      <th
                        scope="col"
                        className="w-[108px] px-2 py-1.5 font-medium lg:w-[136px]"
                      >
                        {t("extensions.defaultForNew")}
                      </th>
                      <th
                        scope="col"
                        className="hidden w-[96px] px-2 py-1.5 font-medium sm:table-cell lg:w-[116px]"
                      >
                        {t("extensions.strictIntegrity")}
                      </th>
                      <th
                        scope="col"
                        className="w-[82px] px-3 py-1.5 text-right font-medium lg:w-[92px]"
                      >
                        {t("common.actions")}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredExtensions.map((ext) => {
                      const isToggling = togglingId === ext.id;
                      const isTogglingStrict = togglingStrictId === ext.id;
                      const isVerifying = verifyingId === ext.id;
                      const isTrusting = trustingId === ext.id;
                      const engine = extEngine(ext);
                      const displayHash =
                        ext.tree_sha256 || ext.xpi_sha256 || null;
                      const integrity = integrityById[ext.id] ?? null;
                      const showTrustButton =
                        integrity?.state === "mismatch" ||
                        integrity?.state === "unrecorded" ||
                        (!ext.tree_sha256 && integrity !== null);

                      return (
                        <tr
                          key={ext.id}
                          data-table-row=""
                          data-testid={`extension-row-${ext.id}`}
                        >
                          <td className="overflow-hidden px-3 py-2.5 align-middle">
                            <div className="flex min-w-0 items-center gap-2.5">
                              <ExtensionIcon
                                name={ext.name}
                                iconRelPath={ext.icon_rel_path}
                              />
                              <div className="min-w-0 flex-1">
                                <div className="flex min-w-0 items-center gap-1.5">
                                  <span
                                    title={ext.name}
                                    className="min-w-0 truncate text-[12.5px] font-medium leading-4 text-text-primary"
                                  >
                                    <DistinctName name={ext.name} />
                                  </span>
                                  <Badge
                                    variant={
                                      engine === "chromium"
                                        ? "accent"
                                        : "neutral"
                                    }
                                    className="shrink-0 px-1.5 text-[10px]"
                                  >
                                    {engine === "chromium"
                                      ? t("engines.chromium")
                                      : t("engines.firefox")}
                                  </Badge>
                                </div>
                                <div
                                  title={ext.addon_id}
                                  className="truncate font-mono text-[11px] leading-4 tabular-nums text-text-muted"
                                >
                                  {ext.addon_id || ext.dir_rel_path || "—"}
                                </div>
                              </div>
                            </div>
                          </td>

                          <td className="overflow-hidden px-2 py-2.5 align-middle whitespace-nowrap">
                            <Badge
                              variant="neutral"
                              className="max-w-full truncate tabular-nums"
                            >
                              {ext.version || "—"}
                            </Badge>
                          </td>

                          <td className="hidden overflow-hidden px-2 py-2.5 align-middle md:table-cell">
                            <div className="flex min-w-0 flex-col gap-1">
                              <div className="flex min-w-0 items-center gap-1">
                                {displayHash ? (
                                  <>
                                    <span
                                      title={displayHash}
                                      data-testid={`extension-hash-${ext.id}`}
                                      className="min-w-0 truncate font-mono text-[11px] tabular-nums text-text-secondary"
                                    >
                                      {displayHash.slice(0, 12)}…
                                    </span>
                                    <button
                                      type="button"
                                      aria-label={t("extensions.copyHashAria")}
                                      data-testid={`extension-copy-hash-${ext.id}`}
                                      onClick={() => handleCopyHash(displayHash)}
                                      className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded text-text-muted transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary"
                                    >
                                      <Copy className="h-3 w-3" />
                                    </button>
                                  </>
                                ) : (
                                  <span className="text-[11px] text-text-muted">
                                    {t("extensions.noHashRecorded")}
                                  </span>
                                )}
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="xs"
                                  className="h-5 shrink-0 px-1.5 text-[10.5px]"
                                  data-testid={`extension-verify-btn-${ext.id}`}
                                  loading={isVerifying}
                                  onClick={() => void handleVerifyIntegrity(ext)}
                                >
                                  {t("extensions.verifyBtn")}
                                </Button>
                              </div>

                              {(integrity || showTrustButton) && (
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {integrity && (
                                    <Badge
                                      variant={integrityBadgeVariant(
                                        integrity.state
                                      )}
                                      data-testid={`extension-integrity-badge-${ext.id}`}
                                      className="gap-1 px-1.5 text-[10px]"
                                    >
                                      {integrity.state === "verified" ? (
                                        <CheckCircle2 className="h-2.5 w-2.5 shrink-0" />
                                      ) : (
                                        <ShieldAlert className="h-2.5 w-2.5 shrink-0" />
                                      )}
                                      <span>
                                        {t(
                                          `extensions.integrityState.${integrity.state}`
                                        )}
                                      </span>
                                    </Badge>
                                  )}
                                  {showTrustButton && (
                                    <Button
                                      type="button"
                                      variant="secondary"
                                      size="xs"
                                      className="h-5 px-1.5 text-[10px]"
                                      data-testid={`extension-trust-btn-${ext.id}`}
                                      loading={isTrusting}
                                      onClick={() => void handleTrustHash(ext)}
                                    >
                                      {t("extensions.trustHashBtn")}
                                    </Button>
                                  )}
                                </div>
                              )}
                            </div>
                          </td>

                          <td className="overflow-hidden px-2 py-2.5 align-middle whitespace-nowrap">
                            <div className="inline-flex max-w-full min-w-0 items-center gap-1.5">
                              <Switch
                                checked={ext.enabled_by_default}
                                disabled={isToggling}
                                aria-label={`${t("extensions.defaultForNew")}: ${ext.name}`}
                                data-testid={`extension-default-switch-${ext.id}`}
                                onCheckedChange={(checked) =>
                                  toggleDefaultMutation.mutate({
                                    id: ext.id,
                                    enabled: checked,
                                  })
                                }
                              />
                              <span className="hidden truncate text-[11px] text-text-secondary lg:inline">
                                {ext.enabled_by_default
                                  ? t("common.enabled")
                                  : t("common.disabled")}
                              </span>
                            </div>
                          </td>

                          <td className="hidden overflow-hidden px-2 py-2.5 align-middle whitespace-nowrap sm:table-cell">
                            <div className="inline-flex max-w-full min-w-0 items-center gap-1.5">
                              <Switch
                                checked={ext.strict_integrity ?? false}
                                disabled={isTogglingStrict}
                                aria-label={`${t("extensions.strictIntegrity")}: ${ext.name}`}
                                data-testid={`extension-strict-switch-${ext.id}`}
                                onCheckedChange={(checked) =>
                                  toggleStrictMutation.mutate({
                                    id: ext.id,
                                    strict: checked,
                                  })
                                }
                              />
                            </div>
                          </td>

                          <td className="overflow-hidden px-3 py-2.5 align-middle text-right whitespace-nowrap">
                            <Button
                              variant="ghost"
                              size="xs"
                              data-testid={`extension-delete-btn-${ext.id}`}
                              className="cfm-row-reveal text-text-secondary hover:bg-status-danger-bg hover:text-status-danger"
                              onClick={() => setExtensionToDelete(ext)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              <span className="sr-only lg:not-sr-only">
                                {t("common.delete")}
                              </span>
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </PageBody>
      </div>

      {/* Manual Extension Path Fallback Dialog (Firefox .xpi or Chromium dir/.zip/.crx) */}
      <Dialog
        open={pathModalOpen}
        onOpenChange={(open) => {
          if (!isImporting) {
            setPathModalOpen(open);
            if (!open) {
              setManualPathError(null);
            }
          }
        }}
      >
        <DialogContent className="h-[258px] max-w-[480px]" closeLabel={t("common.close")}>
          <form
            onSubmit={handleManualImportSubmit}
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
          >
            <DialogHeader>
              <DialogTitle>{t("extensions.importTitle")}</DialogTitle>
            </DialogHeader>
            <DialogBody className="space-y-3">
              <SegmentedChoice
                label={t("quickCreate.engineLabel")}
                options={[
                  { id: "camoufox", label: "Firefox" },
                  { id: "chromium", label: "Chromium" },
                ]}
                value={manualEngine}
                disabled={isImporting}
                testIdPrefix="extension-manual-engine"
                onChange={(engine) => {
                  setManualEngine(engine);
                  setManualPathError(null);
                }}
              />
              <div className="space-y-1.5">
                <DialogDescription className="min-h-[3.2em]">
                  {manualEngine === "chromium"
                    ? t("extensions.chromiumPathDesc")
                    : t("extensions.firefoxPathDesc")}
                </DialogDescription>
                <PathInput
                  id="extension-xpi-path"
                  data-testid="extension-xpi-path-input"
                  autoFocus
                  aria-label={t("extensions.extensionPath")}
                  value={manualPath}
                  onChange={(e) => {
                    setManualPath(e.target.value);
                    setManualPathError(null);
                  }}
                  placeholder={
                    manualEngine === "chromium"
                      ? t("extensions.chromiumPathPlaceholder")
                      : t("extensions.pathPlaceholder")
                  }
                  error={manualPathError !== null}
                  disabled={isImporting}
                  onBrowse={handleBrowseInModal}
                  directory={
                    manualEngine === "chromium"
                      ? {
                          fileLabel: t("extensions.importChromiumArchive"),
                          folderLabel: t("extensions.importChromiumDir"),
                          onBrowse: handleBrowseChromiumDirInModal,
                        }
                      : undefined
                  }
                />
              </div>
              {manualPathError && (
                <p
                  role="alert"
                  className="text-[12px] leading-[1.6] text-status-danger"
                >
                  {manualPathError}
                </p>
              )}
            </DialogBody>
            <DialogFooter>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={isImporting}
                onClick={() => setPathModalOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                data-testid="extension-xpi-submit-btn"
                disabled={!manualPath.trim()}
                loading={isImporting}
                aria-label={isImporting ? t("extensions.importing") : undefined}
              >
                {t("extensions.import")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Extension Confirmation */}
      <ConfirmDialog
        open={extensionToDelete !== null}
        onOpenChange={(open) => {
          if (!open && !deleteMutation.isPending) {
            setExtensionToDelete(null);
          }
        }}
        title={t("extensions.deleteTitle")}
        description={t("extensions.deleteConfirm", {
          name: extensionToDelete?.name ?? "",
        })}
        confirmLabel={t("common.delete")}
        variant="danger"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (extensionToDelete) {
            deleteMutation.mutate(extensionToDelete.id);
          }
        }}
      />
    </section>
  );
}
