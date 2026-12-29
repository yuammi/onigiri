import { LoadingStatus } from "@/components/ui/LoadingStatus";
import { DistinctName } from "@/components/ui/DistinctName";
import { ViewModeSwitch } from "@/components/ui/ViewModeSwitch";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ClipboardCopy,
  Download,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Upload,
  Users,
  X,
} from "lucide-react";
import { AnimatePresence, m } from "motion/react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  ConfirmDialog,
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuTrigger,
  CountryFlag,
  EmptyState,
  SearchField,
  Popover,
  PopoverContent,
  PopoverTrigger,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SignalBars,
} from "@/components/ui";
import {
  api,
  type ProxyHealthStatus,
  type ProxyNode,
  type ProxyUsage,
} from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { formatDateTime, formatRelativeTime } from "@/lib/format";
import { MOTION_SPRING, useMotionAllowed } from "@/lib/motion";
import { writeClipboardText } from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useScrollFade } from "@/lib/useScrollFade";
import { useUiStore } from "@/stores/uiStore";
import { BatchProxyImportModal } from "./BatchProxyImportModal";
import { ProxyExportDialog } from "./ProxyExportDialog";
import { ProxyFormModal } from "./ProxyFormModal";

export interface ProxiesViewProps {
  className?: string;
}

type HealthFilter = "all" | ProxyHealthStatus;

function formatEndpoint(proxy: ProxyNode): string {
  const host = proxy.host.includes(":") && !proxy.host.startsWith("[")
    ? `[${proxy.host}]`
    : proxy.host;
  return `${host}:${proxy.port}`;
}

function getDisplayName(proxy: ProxyNode): string {
  return proxy.name.trim() || formatEndpoint(proxy);
}

function formatLocationLine(proxy: ProxyNode): string {
  const place = [proxy.last_city, proxy.last_country]
    .filter((v): v is string => Boolean(v && v.trim()))
    .join(", ");
  const parts = [place, proxy.last_timezone].filter((v): v is string =>
    Boolean(v && v.trim())
  );
  return parts.join(" · ");
}

function healthDotClass(status: ProxyHealthStatus): string {
  switch (status) {
    case "ok":
      return "bg-status-ok";
    case "warn":
      return "bg-status-warn";
    case "error":
      return "bg-status-danger";
    case "unchecked":
      return "border border-status-idle bg-transparent";
  }
}

interface BoundProfilesCellProps {
  proxy: ProxyNode;
  derivedUsage: ProxyUsage;
}

function BoundProfilesCell({ proxy, derivedUsage }: BoundProfilesCellProps) {
  const { t } = useTranslation();
  const [open, setOpen] = React.useState(false);

  const usageQuery = useQuery({
    queryKey: queryKeys.proxyUsage(proxy.id),
    queryFn: () => api.getProxyUsage(proxy.id),
    enabled: open,
  });

  const usage = usageQuery.data ?? derivedUsage;
  const count = usage.count;
  const names = usage.profile_names;

  if (count === 0) {
    return (
      <span className="text-[12px] text-text-muted">
        {t("proxies.unbound")}
      </span>
    );
  }

  const isShared = count >= 2;
  const previewNames =
    names.length <= 2
      ? names.join(", ")
      : `${names.slice(0, 2).join(", ")} +${names.length - 2}`;

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          title={names.join(", ")}
          data-testid={`proxy-bound-trigger-${proxy.id}`}
          className="group flex w-full min-w-0 max-w-full flex-col items-start gap-0.5 overflow-hidden rounded-[var(--radius-sm)] text-left focus-visible:outline-none"
        >
          {isShared ? (
            <Badge
              variant="warn"
              data-testid={`proxy-reuse-warning-${proxy.id}`}
              className="max-w-full overflow-hidden group-hover:opacity-90 transition-opacity"
            >
              <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
              <span className="truncate tabular-nums">
                {t("proxies.sharedBadge", { count })}
              </span>
            </Badge>
          ) : (
            <Badge
              variant="neutral"
              className="max-w-full overflow-hidden tabular-nums group-hover:border-border-strong transition-colors"
            >
              <Users className="h-3 w-3 shrink-0 text-text-muted" aria-hidden="true" />
              <span className="truncate">{t("proxies.boundCount", { count })}</span>
            </Badge>
          )}
          {previewNames && (
            <span className="w-full truncate text-[11px] leading-4 text-text-secondary">
              {previewNames}
            </span>
          )}
        </button>
      </PopoverTrigger>

      <PopoverContent
        align="start"
        className="w-72 p-3"
        data-testid={`proxy-usage-popover-${proxy.id}`}
      >
        <div className="flex flex-col gap-2.5">
          <div className="flex items-center justify-between gap-2 pb-2">
            <span className="text-[12px] font-semibold text-text-primary">
              {t("proxies.columns.boundProfiles")}
            </span>
            <Badge variant={isShared ? "warn" : "neutral"} className="tabular-nums">
              {count}
            </Badge>
          </div>

          {isShared && (
            <div
              role="status"
              className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-2.5 py-2 text-[11px] leading-[1.6] text-status-warn"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>
                {t("proxyPopover.sharedWarning", {
                  count,
                  names: names.join(", "),
                })}
              </span>
            </div>
          )}

          {usageQuery.isFetching && names.length === 0 ? (
            <div className="py-2 text-[12px] text-text-muted">
              {t("common.loading")}
            </div>
          ) : (
            <ul className="max-h-44 space-y-1 overflow-y-auto">
              {names.map((profileName, idx) => (
                <li
                  key={usage.profile_ids[idx] ?? `${profileName}-${idx}`}
                  className="flex items-center gap-2 py-1.5 text-[12px] text-text-primary"
                >
                  <span
                    aria-hidden="true"
                    className="h-1.5 w-1.5 shrink-0 rounded-full bg-text-muted"
                  />
                  <span className="truncate">{profileName}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}

export function ProxiesView({ className }: ProxiesViewProps) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();

  const proxyBatchCheck = useUiStore((s) => s.proxyBatchCheck);
  const proxiesViewMode = useUiStore((s) => s.proxiesViewMode);
  const setProxiesViewMode = useUiStore((s) => s.setProxiesViewMode);
  const startProxyBatchCheck = useUiStore((s) => s.startProxyBatchCheck);
  const clearProxyBatchCheck = useUiStore((s) => s.clearProxyBatchCheck);
  const pushToast = useUiStore((s) => s.pushToast);
  const setBottomDockVisible = useUiStore((s) => s.setBottomDockVisible);
  const motionAllowed = useMotionAllowed();

  const [searchQuery, setSearchQuery] = React.useState("");
  const [healthFilter, setHealthFilter] = React.useState<HealthFilter>("all");
  const [formOpen, setFormOpen] = React.useState(false);
  const [editingProxy, setEditingProxy] = React.useState<ProxyNode | null>(
    null
  );
  const [batchImportOpen, setBatchImportOpen] = React.useState(false);
  const [exportOpen, setExportOpen] = React.useState(false);
  const [deletingProxy, setDeletingProxy] = React.useState<ProxyNode | null>(
    null
  );
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(
    () => new Set()
  );
  const hasSelectionDock = selectedIds.size > 0;

  React.useEffect(() => {
    setBottomDockVisible(hasSelectionDock);
    return () => {
      setBottomDockVisible(false);
    };
  }, [hasSelectionDock, setBottomDockVisible]);
  const [batchDeleteOpen, setBatchDeleteOpen] = React.useState(false);
  const [batchBusy, setBatchBusy] = React.useState(false);
  const [checkingProxyIds, setCheckingProxyIds] = React.useState<Set<string>>(
    () => new Set()
  );

  const proxiesQuery = useQuery({
    queryKey: queryKeys.proxies,
    queryFn: () => api.listProxies(),
  });

  const profilesQuery = useQuery({
    queryKey: queryKeys.profiles(null),
    queryFn: () => api.listProfiles(null),
  });

  const proxies = proxiesQuery.data ?? [];

  const derivedUsageByProxyId = React.useMemo(() => {
    const map = new Map<string, ProxyUsage>();
    for (const profile of profilesQuery.data ?? []) {
      if (!profile.proxy_id) continue;
      let entry = map.get(profile.proxy_id);
      if (!entry) {
        entry = {
          proxy_id: profile.proxy_id,
          count: 0,
          profile_ids: [],
          profile_names: [],
        };
        map.set(profile.proxy_id, entry);
      }
      entry.count += 1;
      entry.profile_ids.push(profile.id);
      entry.profile_names.push(profile.name);
    }
    return map;
  }, [profilesQuery.data]);

  const filteredProxies = React.useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return proxies.filter((proxy) => {
      if (healthFilter !== "all" && proxy.health_status !== healthFilter) {
        return false;
      }
      if (!query) {
        return true;
      }
      const haystack = [
        proxy.name,
        proxy.host,
        String(proxy.port),
        proxy.protocol,
        proxy.last_exit_ip ?? "",
        proxy.last_country ?? "",
        proxy.last_city ?? "",
        proxy.last_timezone ?? "",
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [proxies, searchQuery, healthFilter]);

  const exportTargets = React.useMemo(
    () =>
      selectedIds.size > 0
        ? proxies.filter((p) => selectedIds.has(p.id))
        : filteredProxies,
    [selectedIds, proxies, filteredProxies]
  );

  const checkAllMutation = useMutation({
    mutationFn: () => {
      if (proxies.length > 0) {
        startProxyBatchCheck(proxies.length);
      }
      return api.checkAllProxies();
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      clearProxyBatchCheck();
      pushToast({ message: t("proxies.checkedToast"), tone: "success" });
    },
    onError: (err) => {
      clearProxyBatchCheck();
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteProxy(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxyUsageAll });
      setDeletingProxy(null);
      pushToast({ message: t("proxies.deletedToast"), tone: "success" });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const handleCheckSingle = async (proxyId: string) => {
    setCheckingProxyIds((prev) => {
      const next = new Set(prev);
      next.add(proxyId);
      return next;
    });
    try {
      const report = await api.checkProxy(proxyId);
      queryClient.setQueryData<ProxyNode[] | undefined>(
        queryKeys.proxies,
        (prev) =>
          prev?.map((item) =>
            item.id === proxyId
              ? {
                  ...item,
                  last_exit_ip: report.exit_ip,
                  last_country: report.country,
                  last_city: report.city,
                  last_timezone: report.timezone,
                  last_latitude: report.latitude,
                  last_longitude: report.longitude,
                  last_latency_ms: report.latency_ms,
                  health_status: report.health_status,
                  last_checked_at: report.checked_at,
                }
              : item
          )
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      pushToast({ message: t("proxies.checkedToast"), tone: "success" });
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      setCheckingProxyIds((prev) => {
        const next = new Set(prev);
        next.delete(proxyId);
        return next;
      });
    }
  };

  const scrollFadeRef = useScrollFade<HTMLDivElement>();
  const isCheckingAll =
    checkAllMutation.isPending || Boolean(proxyBatchCheck?.inProgress);
  const progressCompleted = proxyBatchCheck?.completed ?? 0;
  const progressTotal = proxyBatchCheck?.total ?? proxies.length;
  const progressPct =
    progressTotal > 0
      ? Math.min(100, Math.round((progressCompleted / progressTotal) * 100))
      : 0;

  const hasActiveFilters =
    searchQuery.trim().length > 0 || healthFilter !== "all";

  const deletingUsage = deletingProxy
    ? derivedUsageByProxyId.get(deletingProxy.id)
    : undefined;
  const deletingBoundCount = deletingUsage?.count ?? 0;

  const healthyCount = React.useMemo(
    () => proxies.filter((p) => p.health_status === "ok").length,
    [proxies]
  );

  React.useEffect(() => {
    if (selectedIds.size === 0) return;
    const valid = new Set(proxies.map((p) => p.id));
    let changed = false;
    const next = new Set<string>();
    for (const id of selectedIds) {
      if (valid.has(id)) next.add(id);
      else changed = true;
    }
    if (changed) setSelectedIds(next);
  }, [proxies, selectedIds]);

  React.useEffect(() => {
    if (selectedIds.size === 0) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      if (document.querySelector('[role="dialog"]')) return;
      setSelectedIds(new Set());
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedIds.size]);

  const toggleProxySelected = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleBatchCheckSelected = async () => {
    const ids = [...selectedIds];
    if (ids.length === 0) return;
    setBatchBusy(true);
    try {
      for (const id of ids) {
        await handleCheckSingle(id);
      }
      setSelectedIds(new Set());
    } finally {
      setBatchBusy(false);
    }
  };

  const handleBatchDeleteSelected = async () => {
    const ids = [...selectedIds];
    if (ids.length === 0) return;
    setBatchBusy(true);
    const deletedIds: string[] = [];
    try {
      for (const id of ids) {
        await api.deleteProxy(id);
        deletedIds.push(id);
      }
      setSelectedIds(new Set());
      setBatchDeleteOpen(false);
      pushToast({ message: t("proxies.deletedToast"), tone: "success" });
    } catch (err) {
      if (deletedIds.length > 0) {
        const removed = new Set(deletedIds);
        setSelectedIds((prev) => {
          const next = new Set<string>();
          for (const id of prev) {
            if (!removed.has(id)) {
              next.add(id);
            }
          }
          return next;
        });
      }
      setBatchDeleteOpen(false);
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      if (deletedIds.length > 0) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
        void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        void queryClient.invalidateQueries({ queryKey: queryKeys.proxyUsageAll });
      }
      setBatchBusy(false);
    }
  };

  const renderProxyContextMenu = (proxy: ProxyNode) => {
    const endpoint = formatEndpoint(proxy);
    const isCheckingRow = checkingProxyIds.has(proxy.id);
    return (
      <ContextMenuContent>
        <ContextMenuLabel>{getDisplayName(proxy)}</ContextMenuLabel>
        <ContextMenuItem
          disabled={isCheckingRow || isCheckingAll}
          onSelect={() => void handleCheckSingle(proxy.id)}
        >
          <RefreshCw />
          <span>{t("proxies.checkNow")}</span>
        </ContextMenuItem>
        <ContextMenuItem
          onSelect={() => {
            setEditingProxy(proxy);
            setFormOpen(true);
          }}
        >
          <Pencil />
          <span>{t("common.edit")}</span>
        </ContextMenuItem>
        <ContextMenuItem
          onSelect={() => {
            void writeClipboardText(endpoint).then((ok) => {
              if (ok) {
                pushToast({ message: t("common.copied"), tone: "success" });
              } else {
                pushToast({
                  message: t("common.clipboardFailed"),
                  tone: "danger",
                });
              }
            });
          }}
        >
          <ClipboardCopy />
          <span>{t("proxies.copyEndpoint")}</span>
        </ContextMenuItem>
        <ContextMenuSeparator />
        <ContextMenuItem danger onSelect={() => setDeletingProxy(proxy)}>
          <Trash2 />
          <span>{t("common.delete")}</span>
        </ContextMenuItem>
      </ContextMenuContent>
    );
  };

  return (
    <section
      aria-label={t("proxies.title")}
      data-testid="proxies-view"
      className={cn("flex min-h-0 flex-1 flex-col overflow-hidden bg-bg-canvas", className)}
    >
      {/* Live inline Check All progress strip */}
      {isCheckingAll && (
        <div
          data-testid="proxies-check-all-progress"
          className="flex shrink-0 flex-col gap-1.5 bg-[var(--tint-subtle)] px-6 py-2"
        >
          <div className="flex items-center justify-between text-[12px]">
            <div className="flex items-center gap-2 text-text-primary">
              <RefreshCw className="h-3.5 w-3.5 animate-spin text-text-primary" />
              <span className="tabular-nums">
                {t("proxies.checkingAll", {
                  completed: progressCompleted,
                  total: progressTotal,
                })}
              </span>
            </div>
            <span className="font-mono text-[11px] tabular-nums text-text-secondary">
              {progressPct}%
            </span>
          </div>
          <div
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={progressTotal}
            aria-valuenow={progressCompleted}
            className="h-1 w-full overflow-hidden rounded-full bg-[var(--tint-active)]"
          >
            <div
              className="h-full rounded-full bg-cta-primary-bg transition-[width] duration-200"
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>
      )}

      {/* Main Scrollable Studio Canvas */}
      <div
        ref={scrollFadeRef}
        className="cfm-scroll-fade flex min-h-0 flex-1 flex-col overflow-auto bg-bg-canvas"
      >
        <PageBody>
          <PageHeader
            title={t("proxies.title")}
            summary={
              <>
                <span>
                  {t("proxies.metrics.available")}{" "}
                  <strong className="font-semibold text-text-primary">
                    {healthyCount}/{proxies.length}
                  </strong>
                </span>
                {proxies.length > 0 && (
                  <span data-testid="proxies-row-count">
                    {t("common.rowCount", {
                      shown: filteredProxies.length,
                      total: proxies.length,
                    })}
                  </span>
                )}
              </>
            }
          >
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="toolbar"
                data-testid="proxies-check-all-btn"
                disabled={isCheckingAll || proxies.length === 0}
                onClick={() => checkAllMutation.mutate()}
              >
                {isCheckingAll ? (
                  <RefreshCw className="h-3.5 w-3.5 animate-spin text-text-primary" />
                ) : (
                  <Activity className="h-3.5 w-3.5 text-text-muted" />
                )}
                <span className="tabular-nums">
                  {isCheckingAll && progressTotal > 0
                    ? t("proxies.checkingAll", {
                        completed: progressCompleted,
                        total: progressTotal,
                      })
                    : t("proxies.checkAll")}
                </span>
              </Button>

              <Button
                variant="secondary"
                size="toolbar"
                data-testid="proxies-batch-import-btn"
                onClick={() => setBatchImportOpen(true)}
              >
                <Upload className="h-3.5 w-3.5 text-text-muted" />
                <span>{t("proxies.batchImport")}</span>
              </Button>

              <Button
                variant="secondary"
                size="toolbar"
                data-testid="proxies-export-btn"
                disabled={filteredProxies.length === 0}
                onClick={() => setExportOpen(true)}
              >
                <Download className="h-3.5 w-3.5 text-text-muted" />
                <span>{t("proxies.exportBtn")}</span>
              </Button>

              <Button
                variant="primary"
                size="toolbar"
                data-testid="proxies-add-btn"
                onClick={() => {
                  setEditingProxy(null);
                  setFormOpen(true);
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("proxies.addProxy")}</span>
              </Button>
            </div>
          </PageHeader>

          {/* Unified Toolbar: Left = Status Filter + Clear | Right = Fixed [View Toggle] + [Search] */}
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
              <div className="w-[136px] shrink-0">
                <Select
                  value={healthFilter}
                  onValueChange={(value) => setHealthFilter(value as HealthFilter)}
                >
                  <SelectTrigger
                    aria-label={t("common.status")}
                    data-testid="proxies-health-filter"
                    className="h-(--control-toolbar) rounded-full border-border-hairline bg-bg-surface text-[12px]"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t("proxies.filterAll")}</SelectItem>
                    <SelectItem value="ok">{t("proxies.filterOk")}</SelectItem>
                    <SelectItem value="warn">{t("proxies.filterWarn")}</SelectItem>
                    <SelectItem value="error">{t("proxies.filterError")}</SelectItem>
                    <SelectItem value="unchecked">
                      {t("proxies.filterUnchecked")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {hasActiveFilters && filteredProxies.length > 0 && (
                <Button
                  variant="ghost"
                  size="xs"
                  data-testid="proxies-clear-filters-inline"
                  className="h-(--control-sm) rounded-full px-2.5 text-[11.5px]"
                  onClick={() => {
                    setSearchQuery("");
                    setHealthFilter("all");
                  }}
                >
                  {t("profiles.clearFilters")}
                </Button>
              )}
            </div>

            {/* Anchored Right Controls (matches ProfilesView 1:1, zero layout shift) */}
            <div className="flex shrink-0 items-center gap-2">
              <ViewModeSwitch
                label={t("profiles.viewMode.label")}
                gridLabel={t("proxies.viewMode.cards")}
                listLabel={t("proxies.viewMode.table")}
                listValue="table"
                value={proxiesViewMode}
                onChange={setProxiesViewMode}
                testIdPrefix="proxies-layout"
              />

              <SearchField
                className="w-[172px] sm:w-[200px] md:w-[240px]"
                data-testid="proxies-search-input"
                data-global-search="proxies"
                value={searchQuery}
                onChange={setSearchQuery}
                placeholder={t("proxies.searchPlaceholder")}
                aria-label={t("proxies.searchPlaceholder")}
              />
            </div>
          </div>

          {proxiesQuery.isLoading ? (
            <LoadingStatus />
          ) : proxiesQuery.isError ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 px-6 py-16 text-center">
              <div className="flex items-center gap-2 text-[13px] text-status-danger">
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{formatAppError(t, proxiesQuery.error)}</span>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void proxiesQuery.refetch()}
              >
                {t("common.retry")}
              </Button>
            </div>
          ) : proxies.length === 0 ? (
            <EmptyState
              illustration="proxies"
              className="flex-1 pb-10"
              title={t("proxies.emptyTitle")}
              description={t("proxies.emptyDesc")}
              action={
                <>
                  <Button
                    variant="primary"
                    size="toolbar"
                    onClick={() => {
                      setEditingProxy(null);
                      setFormOpen(true);
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    <span>{t("proxies.addProxy")}</span>
                  </Button>
                  <Button
                    variant="secondary"
                    size="toolbar"
                    onClick={() => setBatchImportOpen(true)}
                  >
                    <Upload className="h-3.5 w-3.5" />
                    <span>{t("proxies.batchImport")}</span>
                  </Button>
                </>
              }
            />
          ) : filteredProxies.length === 0 ? (
            <EmptyState
              icon={<Search className="h-5 w-5" />}
              className="flex-1 pb-10"
              title={t("proxies.emptyFiltered")}
              action={
                hasActiveFilters ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    className="rounded-full"
                    onClick={() => {
                      setSearchQuery("");
                      setHealthFilter("all");
                    }}
                  >
                    {t("profiles.clearFilters")}
                  </Button>
                ) : undefined
              }
            />
          ) : proxiesViewMode === "grid" ? (
            /* ======================== CLASH-STYLE LATENCY CARDS (Default, ZERO green rings!) ======================== */
            <div
              data-testid="proxies-card-grid"
              className="grid grid-cols-1 gap-3.5 pb-20 sm:grid-cols-2 lg:grid-cols-3"
            >
              {filteredProxies.map((proxy) => {
                const displayName = getDisplayName(proxy);
                const endpoint = formatEndpoint(proxy);
                const hasAuth = Boolean(proxy.username || proxy.has_password);
                const locationLine = formatLocationLine(proxy);
                const isCheckingRow = checkingProxyIds.has(proxy.id);
                const isSelected = selectedIds.has(proxy.id);
                const usage: ProxyUsage = derivedUsageByProxyId.get(proxy.id) ?? {
                  proxy_id: proxy.id,
                  count: 0,
                  profile_ids: [],
                  profile_names: [],
                };
                const latencyColor =
                  proxy.health_status === "error"
                    ? "text-status-danger"
                    : proxy.health_status === "warn"
                      ? "text-status-warn"
                      : proxy.health_status === "ok"
                        ? "text-status-ok"
                        : "text-text-muted";

                return (
                  <ContextMenu key={proxy.id}>
                    <ContextMenuTrigger asChild>
                      <article
                        data-testid={`proxy-row-${proxy.id}`}
                        data-selected={isSelected ? "true" : undefined}
                        className="cfm-studio-card group flex flex-col justify-between rounded-[var(--radius-lg)] p-4"
                      >
                        <div className="space-y-3">
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex min-w-0 items-center gap-2.5">
                              <CountryFlag countryCode={proxy.last_country} />
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5">
                                  <span
                                    title={displayName}
                                    className="truncate text-[13px] font-semibold text-text-primary"
                                  >
                                    <DistinctName name={displayName} />
                                  </span>
                                  <Badge
                                    variant="neutral"
                                    className="shrink-0 font-mono text-[9.5px]"
                                  >
                                    {proxy.protocol.toUpperCase()}
                                  </Badge>
                                  {hasAuth && (
                                    <KeyRound
                                      className="h-3 w-3 shrink-0 text-text-muted"
                                      aria-label={t("proxies.authBadge")}
                                    />
                                  )}
                                </div>
                                <div
                                  title={endpoint}
                                  className="truncate font-mono text-[11px] tabular-nums text-text-muted"
                                >
                                  {endpoint}
                                </div>
                              </div>
                            </div>

                            <div className="flex shrink-0 items-center gap-0.5">
                              <Button
                                variant="ghost"
                                size="icon"
                                aria-label={t("common.edit")}
                                title={t("common.edit")}
                                data-testid={`proxy-edit-btn-${proxy.id}`}
                                className="h-6 w-6 rounded-full opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100"
                                onClick={() => {
                                  setEditingProxy(proxy);
                                  setFormOpen(true);
                                }}
                              >
                                <Pencil className="h-3 w-3" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                aria-label={t("common.delete")}
                                title={t("common.delete")}
                                data-testid={`proxy-delete-btn-${proxy.id}`}
                                className="h-6 w-6 rounded-full opacity-0 transition-opacity hover:bg-status-danger-bg hover:text-status-danger group-hover:opacity-100 group-focus-within:opacity-100"
                                onClick={() => setDeletingProxy(proxy)}
                              >
                                <Trash2 className="h-3 w-3" />
                              </Button>
                              <input
                                type="checkbox"
                                aria-label={displayName}
                                checked={isSelected}
                                onChange={() => toggleProxySelected(proxy.id)}
                                style={{ accentColor: "var(--cta-primary-bg)" }}
                                className={cn(
                                  "ml-0.5 h-3.5 w-3.5 cursor-pointer rounded transition-opacity",
                                  isSelected || selectedIds.size > 0
                                    ? "opacity-100"
                                    : "opacity-35 hover:opacity-100 group-hover:opacity-85"
                                )}
                              />
                            </div>
                          </div>

                          <div className="cfm-studio-well flex items-center justify-between gap-2 rounded-[var(--radius-md)] px-2.5 py-2 text-[11px]">
                            <div className="min-w-0">
                              {proxy.last_exit_ip || locationLine ? (
                                <>
                                  <div className="truncate font-mono text-text-primary tabular-nums">
                                    {proxy.last_exit_ip ?? "—"}
                                  </div>
                                  <div title={locationLine || undefined} className="truncate text-[11px] text-text-secondary">
                                    {locationLine || "—"}
                                  </div>
                                </>
                              ) : (
                                <span className="flex min-h-8 items-center text-pretty text-[11.5px] text-text-secondary">
                                  {proxy.last_checked_at == null ? t("proxies.exitHint") : t("proxies.columns.exitGeo") + " —"}
                                </span>
                              )}
                            </div>
                            <div className="max-w-[120px] shrink-0">
                              <BoundProfilesCell
                                proxy={proxy}
                                derivedUsage={usage}
                              />
                            </div>
                          </div>
                        </div>

                        <div className="mt-3.5 flex items-center justify-between gap-2 pt-2.5">
                          <div className="flex min-w-0 items-center gap-1.5">
                            {proxy.last_latency_ms != null ||
                              proxy.health_status === "error" ? (
                              <SignalBars
                                latencyMs={proxy.last_latency_ms}
                                failed={proxy.health_status === "error"}
                              />
                            ) : (
                              <span
                                aria-hidden="true"
                                className={cn(
                                  "h-1.5 w-1.5 shrink-0 rounded-full",
                                  healthDotClass(proxy.health_status)
                                )}
                              />
                            )}
                            <span
                              className={cn(
                                "truncate font-mono text-[12px] font-semibold tabular-nums",
                                latencyColor
                              )}
                            >
                              {proxy.last_latency_ms != null
                                  ? `${proxy.last_latency_ms}ms`
                                  : t(`proxyPopover.status.${proxy.health_status}`)}
                            </span>
                            {proxy.last_latency_ms != null && (
                              <span className="sr-only">
                                {t(`proxyPopover.status.${proxy.health_status}`)}
                              </span>
                            )}
                            {proxy.last_checked_at != null && (
                              <span
                                title={formatDateTime(
                                  proxy.last_checked_at,
                                  i18n.language
                                )}
                                className="hidden truncate text-[10.5px] text-text-muted sm:inline"
                              >
                                ·{" "}
                                {formatRelativeTime(
                                  proxy.last_checked_at,
                                  i18n.language
                                )}
                              </span>
                            )}
                          </div>

                          <Button
                            variant="soft"
                            size="xs"
                            loading={isCheckingRow}
                            disabled={isCheckingRow || isCheckingAll}
                            data-testid={`proxy-check-btn-${proxy.id}`}
                            onClick={() => void handleCheckSingle(proxy.id)}
                            className="rounded-full px-2.5"
                          >
                            <RefreshCw className="h-3 w-3 text-text-muted" />
                            <span>{t("proxies.checkNow")}</span>
                          </Button>
                        </div>
                      </article>
                    </ContextMenuTrigger>
                    {renderProxyContextMenu(proxy)}
                  </ContextMenu>
                );
              })}
            </div>
          ) : (
            <div className="table-container min-w-0 overflow-x-auto pb-20">
              <table className="cfm-data-table w-full table-fixed text-left">
                <thead className="sticky top-0 z-10">
                  <tr>
                    <th scope="col" className="w-[32px] py-1.5 pl-2.5 pr-1 sm:w-[36px] sm:pl-3">
                      <input
                        type="checkbox"
                        aria-label={t("profiles.dock.selectAll")}
                        checked={
                          filteredProxies.length > 0 &&
                          filteredProxies.every((proxy) => selectedIds.has(proxy.id))
                        }
                        onChange={(e) => {
                          const checked = e.target.checked;
                          setSelectedIds((prev) => {
                            const next = new Set(prev);
                            for (const proxy of filteredProxies) {
                              if (checked) next.add(proxy.id);
                              else next.delete(proxy.id);
                            }
                            return next;
                          });
                        }}
                        style={{ accentColor: "var(--cta-primary-bg)" }}
                        className="h-3.5 w-3.5 cursor-pointer rounded"
                      />
                    </th>
                    <th scope="col" className="px-2.5 py-1.5 font-medium">
                      {t("proxies.columns.nameEndpoint")}
                    </th>
                    <th scope="col" className="w-[128px] px-2 py-1.5 font-medium sm:w-[126px] md:w-[152px] lg:w-[21%]">
                      {t("proxies.columns.exitGeo")}
                    </th>
                    <th scope="col" className="w-[96px] px-2 py-1.5 font-medium md:w-[116px] lg:w-[17%]">
                      {t("proxies.columns.healthLatency")}
                    </th>
                    <th scope="col" className="hidden px-2 py-1.5 font-medium sm:table-cell sm:w-[96px] md:w-[116px] lg:w-[17%]">
                      {t("proxies.columns.boundProfiles")}
                    </th>
                    <th scope="col" className="w-[128px] px-2 py-1.5 text-right font-medium sm:px-3 md:w-[140px]">
                      {t("proxies.columns.actions")}
                    </th>
                  </tr>
                </thead>

                {filteredProxies.length > 0 && (
                  <tbody>
                    {filteredProxies.map((proxy) => {
                      const displayName = getDisplayName(proxy);
                      const endpoint = formatEndpoint(proxy);
                      const hasAuth = Boolean(proxy.username || proxy.has_password);
                      const locationLine = formatLocationLine(proxy);
                      const isCheckingRow = checkingProxyIds.has(proxy.id);
                      const isSelected = selectedIds.has(proxy.id);
                      const usage: ProxyUsage = derivedUsageByProxyId.get(proxy.id) ?? {
                        proxy_id: proxy.id,
                        count: 0,
                        profile_ids: [],
                        profile_names: [],
                      };

                      return (
                        <ContextMenu key={proxy.id}>
                          <ContextMenuTrigger asChild>
                            <tr
                              data-table-row=""
                              data-testid={`proxy-row-${proxy.id}`}
                              data-selected={isSelected ? "true" : undefined}
                              className="group"
                            >
                              {/* 0. SELECTION CHECKBOX */}
                              <td className="w-[32px] py-2.5 pl-2.5 pr-1 align-middle sm:w-[36px] sm:pl-3">
                                <input
                                  type="checkbox"
                                  aria-label={displayName}
                                  checked={isSelected}
                                  onChange={() => toggleProxySelected(proxy.id)}
                                  style={{ accentColor: "var(--cta-primary-bg)" }}
                                  className="h-3.5 w-3.5 cursor-pointer rounded"
                                />
                              </td>

                              {/* 1. NAME / ENDPOINT */}
                              <td className="overflow-hidden px-2.5 py-2.5 align-middle">
                          <div className="flex min-w-0 flex-col gap-0.5">
                            <div className="flex min-w-0 items-center gap-1.5">
                              <span
                                title={displayName}
                                className="min-w-0 truncate text-[12.5px] font-medium leading-4 text-text-primary"
                              >
                                <DistinctName name={displayName} />
                              </span>
                              <Badge variant="neutral" className="shrink-0 text-[10px]">
                                {proxy.protocol.toUpperCase()}
                              </Badge>
                              {hasAuth && (
                                <>
                                  <KeyRound
                                    className="h-3 w-3 shrink-0 text-text-muted md:hidden"
                                    aria-label={t("proxies.authBadge")}
                                  />
                                  <Badge variant="neutral" className="hidden shrink-0 gap-0.5 text-[10px] md:inline-flex">
                                    <KeyRound
                                      className="h-2.5 w-2.5 shrink-0 text-text-muted"
                                      aria-hidden="true"
                                    />
                                    <span>{t("proxies.authBadge")}</span>
                                  </Badge>
                                </>
                              )}
                            </div>
                            <span
                              title={endpoint}
                              className="block truncate font-mono text-[11px] leading-4 tabular-nums text-text-muted"
                            >
                              {endpoint}
                            </span>
                          </div>
                        </td>

                        {/* 2. EXIT IP / LOCATION (bundled SVG flag) */}
                        <td className="overflow-hidden px-2 py-2.5 align-middle">
                          <div className="flex min-w-0 flex-col gap-0.5">
                            <div className="flex min-w-0 items-center gap-1.5">
                              {proxy.last_country && (
                                <CountryFlag countryCode={proxy.last_country} />
                              )}
                              <span
                                title={proxy.last_exit_ip ?? undefined}
                                className="min-w-0 truncate font-mono text-[12px] leading-4 tabular-nums text-text-primary"
                              >
                                {proxy.last_exit_ip ?? "—"}
                              </span>
                            </div>
                            <span
                              title={locationLine || undefined}
                              className="block truncate text-[11px] leading-4 text-text-secondary"
                            >
                              {locationLine || "—"}
                            </span>
                          </div>
                        </td>

                        {/* 3. HEALTH / LATENCY (4-bar signal indicator) */}
                        <td className="overflow-hidden px-2 py-2.5 align-middle">
                          <div className="flex min-w-0 flex-col gap-0.5">
                            <div className="flex min-w-0 items-center gap-1.5">
                              {proxy.last_latency_ms != null ||
                              proxy.health_status === "error" ? (
                                <SignalBars
                                  latencyMs={proxy.last_latency_ms}
                                  failed={proxy.health_status === "error"}
                                />
                              ) : (
                                <span
                                  aria-hidden="true"
                                  className={cn(
                                    "h-1.5 w-1.5 shrink-0 rounded-full",
                                    healthDotClass(proxy.health_status)
                                  )}
                                />
                              )}
                              <span className="truncate text-[12px] font-medium leading-4 text-text-primary">
                                {t(`proxyPopover.status.${proxy.health_status}`)}
                              </span>
                              {proxy.last_latency_ms != null && (
                                <span className="shrink-0 text-[11px] leading-4 tabular-nums text-text-secondary">
                                  {proxy.last_latency_ms}ms
                                </span>
                              )}
                            </div>
                            <span
                              title={
                                proxy.last_checked_at != null
                                  ? formatDateTime(proxy.last_checked_at, i18n.language)
                                  : undefined
                              }
                              className="block truncate text-[11px] leading-4 tabular-nums text-text-muted"
                            >
                              {proxy.last_checked_at != null
                                ? formatRelativeTime(
                                    proxy.last_checked_at,
                                    i18n.language
                                  )
                                : "—"}
                            </span>
                          </div>
                        </td>

                        {/* 4. BOUND PROFILES (Anti-Correlation Occupancy) */}
                        <td className="hidden overflow-hidden px-2 py-2.5 align-middle sm:table-cell">
                          <BoundProfilesCell proxy={proxy} derivedUsage={usage} />
                        </td>

                        {/* 5. ACTIONS (hover-reveal edit/delete) */}
                        <td className="overflow-hidden px-2 py-2.5 align-middle text-right sm:px-3">
                          <div className="inline-flex max-w-full items-center justify-end gap-1">
                            <Button
                              variant="secondary"
                              size="xs"
                              loading={isCheckingRow}
                              disabled={isCheckingRow || isCheckingAll}
                              data-testid={`proxy-check-btn-${proxy.id}`}
                              onClick={() => void handleCheckSingle(proxy.id)}
                              className="shrink-0 whitespace-nowrap px-2"
                            >
                              <RefreshCw className="h-3 w-3 text-text-muted" />
                              <span>{t("proxies.checkNow")}</span>
                            </Button>

                            <Button
                              variant="ghost"
                              size="icon"
                              aria-label={t("common.edit")}
                              title={t("common.edit")}
                              data-testid={`proxy-edit-btn-${proxy.id}`}
                              className="cfm-row-reveal h-6 w-6 shrink-0 rounded-[var(--radius-sm)]"
                              onClick={() => {
                                setEditingProxy(proxy);
                                setFormOpen(true);
                              }}
                            >
                              <Pencil className="h-3.5 w-3.5" />
                            </Button>

                            <Button
                              variant="ghost"
                              size="icon"
                              aria-label={t("common.delete")}
                              title={t("common.delete")}
                              data-testid={`proxy-delete-btn-${proxy.id}`}
                              className="cfm-row-reveal h-6 w-6 shrink-0 rounded-[var(--radius-sm)] hover:bg-status-danger-bg hover:text-status-danger"
                              onClick={() => setDeletingProxy(proxy)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        </td>
                            </tr>
                          </ContextMenuTrigger>
                          {renderProxyContextMenu(proxy)}
                        </ContextMenu>
                      );
                    })}
                  </tbody>
                )}
              </table>
            </div>
        )}
        </PageBody>
      </div>

      {/* Floating Proxy Batch Action Dock */}
      <div className="pointer-events-none fixed inset-x-0 bottom-[44px] z-20 flex justify-center px-4">
        <AnimatePresence initial={false}>
          {selectedIds.size > 0 && (
            <m.div
              role="toolbar"
              data-testid="proxies-floating-dock"
              initial={motionAllowed ? { opacity: 0, y: 12, scale: 0.96 } : false}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={motionAllowed ? { opacity: 0, y: 10, scale: 0.97 } : { opacity: 0 }}
              transition={motionAllowed ? MOTION_SPRING.dock : { duration: 0 }}
              className="cfm-studio-dock pointer-events-auto inline-flex max-w-full flex-wrap items-center justify-center gap-1.5 rounded-[var(--radius-dock)] px-3 py-1.5 text-[12px] text-text-primary sm:rounded-full"
            >
              <span className="pl-1 font-semibold tabular-nums">
                {t("profiles.dock.selectedCount", { count: selectedIds.size })}
              </span>
              <button
                type="button"
                disabled={batchBusy || isCheckingAll}
                onClick={() => void handleBatchCheckSelected()}
                className="cfm-press inline-flex h-7 items-center gap-1.5 rounded-full bg-[var(--tint-hover)] px-2.5 text-[11.5px] font-medium hover:bg-[var(--tint-active)] disabled:opacity-45"
              >
                <Activity className="h-3.5 w-3.5" />
                <span>{t("proxies.checkNow")}</span>
              </button>
              <button
                type="button"
                data-testid="proxies-dock-export-btn"
                disabled={batchBusy}
                onClick={() => setExportOpen(true)}
                className={cn(
                  "cfm-press inline-flex h-7 items-center gap-1.5 rounded-full",
                  "px-2.5 text-[11.5px] font-medium hover:bg-[var(--tint-hover)]",
                  "disabled:opacity-45"
                )}
              >
                <Download className="h-3.5 w-3.5" />
                <span>{t("proxies.exportBtn")}</span>
              </button>
              <button
                type="button"
                disabled={batchBusy}
                onClick={() => setBatchDeleteOpen(true)}
                className="cfm-press inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-[11.5px] font-medium text-status-danger hover:bg-status-danger-bg disabled:opacity-45"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>{t("common.delete")}</span>
              </button>
              <button
                type="button"
                aria-label={t("common.clear")}
                onClick={() => setSelectedIds(new Set())}
                className="cfm-press inline-flex h-6 w-6 items-center justify-center rounded-full text-text-muted hover:bg-[var(--tint-hover)] hover:text-text-primary"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </m.div>
          )}
        </AnimatePresence>
      </div>

      {/* Batch Delete Proxies Confirmation */}
      <ConfirmDialog
        open={batchDeleteOpen}
        onOpenChange={setBatchDeleteOpen}
        title={t("proxies.deleteTitle")}
        description={t("proxies.batchDeleteConfirm", { count: selectedIds.size })}
        confirmLabel={t("common.delete")}
        variant="danger"
        loading={batchBusy}
        onConfirm={() => void handleBatchDeleteSelected()}
      />

      {/* Add / Edit Proxy Modal */}
      <ProxyFormModal
        open={formOpen}
        onOpenChange={(nextOpen) => {
          setFormOpen(nextOpen);
          if (!nextOpen) {
            setEditingProxy(null);
          }
        }}
        proxy={editingProxy}
      />

      {/* Tolerant Batch Import Modal */}
      <BatchProxyImportModal
        open={batchImportOpen}
        onOpenChange={setBatchImportOpen}
      />

      {/* Credential-Safe Proxy Export Dialog */}
      <ProxyExportDialog
        open={exportOpen}
        onOpenChange={setExportOpen}
        proxies={exportTargets}
      />

      {/* Delete Proxy Confirm Dialog */}
      <ConfirmDialog
        open={Boolean(deletingProxy)}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) {
            setDeletingProxy(null);
          }
        }}
        title={t("proxies.deleteTitle")}
        description={
          deletingProxy
            ? deletingBoundCount > 0
              ? t("proxies.deleteBoundConfirm", {
                  name: getDisplayName(deletingProxy),
                  count: deletingBoundCount,
                })
              : t("proxies.deleteConfirm", {
                  name: getDisplayName(deletingProxy),
                })
            : ""
        }
        confirmLabel={t("common.delete")}
        variant="danger"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deletingProxy) {
            deleteMutation.mutate(deletingProxy.id);
          }
        }}
      />
    </section>
  );
}
