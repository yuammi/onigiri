import { WorkspaceBoundary } from "@/components/ui/WorkspaceBoundary";
import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Copy,
  Globe,
  RefreshCw,
  Search,
  XCircle,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  CountryFlag,
  Input,
  Popover,
  PopoverContent,
  PopoverTrigger,
  SignalBars,
  SimpleTooltip,
  type BadgeVariant,
} from "@/components/ui";
import { api, type ProxyHealthStatus, type ProxyNode } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { writeClipboardText } from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { useScrollFade } from "@/lib/useScrollFade";
import { useUiStore } from "@/stores/uiStore";

export interface ProxyBindingSummary {
  profileIds: string[];
  profileNames: string[];
}

export interface ProxyCapsulePopoverProps {
  profileId: string;
  proxy: ProxyNode | null;
  proxies: ProxyNode[];
  proxyBindings: ReadonlyMap<string, ProxyBindingSummary>;
  strictProxyMode: boolean;
  disabled?: boolean;
  variant?: "card" | "list";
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
      return "bg-status-idle";
  }
}

function healthBadgeVariant(status: ProxyHealthStatus): BadgeVariant {
  switch (status) {
    case "ok":
      return "ok";
    case "warn":
      return "warn";
    case "error":
      return "danger";
    case "unchecked":
      return "neutral";
  }
}

const pickerPadding = { top: 12, right: 12, bottom: 12, left: 12 };

// Mount the observer with the portal. The inner wrapper resizes on filtering
// even when the list itself stays the same height.
function ProxyOptions({ children }: React.PropsWithChildren) {
  const scrollRef = useScrollFade();
  return (
    <div
      ref={scrollRef}
      data-testid="proxy-capsule-options"
      className="cfm-scroll-fade min-h-0 flex-auto overflow-y-auto overscroll-contain p-1.5"
    >
      <div className="flow-root">{children}</div>
    </div>
  );
}

// Build choices only inside the mounted portal. Mapping in the trigger
// would allocate the whole proxy library once for every closed card.
function ProxyRows({ items, children }: {
  items: ProxyNode[];
  children: (item: ProxyNode) => React.ReactNode;
}) {
  return items.map(children);
}

export const ProxyCapsulePopover = React.memo(function ProxyCapsulePopover({
  profileId,
  proxy,
  proxies,
  proxyBindings,
  strictProxyMode,
  disabled = false,
  variant = "list",
}: ProxyCapsulePopoverProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const [open, setOpen] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [checking, setChecking] = React.useState(false);
  const [copiedUrl, setCopiedUrl] = React.useState(false);
  const [assigningId, setAssigningId] = React.useState<string | null>(null);
  const triggerRef = React.useRef<HTMLButtonElement>(null);
  const workspace = React.useContext(WorkspaceBoundary);
  const detached = React.useRef<HTMLElement | null>(null);
  const [beside, setBeside] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);

  const usageQuery = useQuery({
    queryKey: queryKeys.proxyUsage(proxy?.id ?? ""),
    queryFn: () => api.getProxyUsage(proxy!.id),
    enabled: open && proxy !== null,
  });

  React.useEffect(() => {
    if (!open) {
      setSearch("");
      setCopiedUrl(false);
    }
  }, [open]);

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    },
    []
  );

  const filteredProxies = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) {
      return proxies;
    }
    return proxies.filter((item) => {
      const haystack = [
        item.name,
        item.protocol,
        item.host,
        String(item.port),
        item.last_exit_ip ?? "",
        item.last_country ?? "",
        item.last_city ?? "",
        item.last_timezone ?? "",
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [proxies, search]);

  const showDirectOption = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      t("proxyPopover.directOption").toLowerCase().includes(q) ||
      "direct".includes(q) ||
      "none".includes(q)
    );
  }, [search, t]);

  const handleCheckNow = async () => {
    if (!proxy || checking) return;
    setChecking(true);
    try {
      await api.checkProxy(proxy.id);
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.proxyUsage(proxy.id),
      });
      pushToast({
        message: t("proxies.checkedToast"),
        tone: "success",
      });
    } catch (err) {
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    } finally {
      setChecking(false);
    }
  };

  const handleAssign = async (targetProxyId: string | null) => {
    if (assigningId !== null) return;
    const key = targetProxyId ?? "__direct__";
    if ((proxy?.id ?? null) === targetProxyId) {
      setOpen(false);
      return;
    }
    setAssigningId(key);
    try {
      const res = await api.assignProfileProxy(profileId, targetProxyId);
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.profileDetail(profileId),
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxyUsageAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });

      if (res.is_reused) {
        pushToast({
          message: t("profiles.proxyReusedToast", {
            count: res.proxy_usage?.count ?? 2,
          }),
          tone: "warning",
        });
      }
      setOpen(false);
    } catch (err) {
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    } finally {
      setAssigningId(null);
    }
  };

  const renderCapsuleSecondLine = () => {
    if (!proxy) {
      if (strictProxyMode) {
        return (
          <span className="inline-flex items-center gap-1 text-[11px] leading-4 text-status-warn">
            <AlertTriangle className="h-3 w-3 shrink-0" />
            <span className="truncate">{t("profiles.strictProxyMissing")}</span>
          </span>
        );
      }
      return null;
    }

    if (proxy.health_status === "error") {
      return (
        <span className="inline-flex items-center gap-1 text-[11px] leading-4 text-status-danger">
          <XCircle className="h-3 w-3 shrink-0" />
          <span className="truncate">{t("profiles.proxyError")}</span>
        </span>
      );
    }

    if (proxy.health_status === "warn") {
      const locationText =
        proxy.last_city || proxy.last_country || t("profiles.timezoneWarning");
      return (
        <span className="inline-flex items-center gap-1 text-[11px] leading-4 text-status-warn">
          <AlertTriangle className="h-3 w-3 shrink-0" />
          <span className="truncate">
            {proxy.last_latency_ms != null ? (
              <span className="tabular-nums">
                {proxy.last_latency_ms}ms ·{" "}
              </span>
            ) : null}
            {locationText}
          </span>
        </span>
      );
    }

    if (
      proxy.health_status === "unchecked" ||
      (proxy.last_latency_ms == null &&
        !proxy.last_city &&
        !proxy.last_country)
    ) {
      return (
        <span className="truncate text-[11px] leading-4 text-text-muted">
          {t("profiles.uncheckedProxy")}
        </span>
      );
    }

    const place = proxy.last_city || proxy.last_country || "";
    return (
      <span className="inline-flex max-w-full items-center gap-1.5 truncate text-[11px] leading-4 text-text-secondary">
        <SignalBars latencyMs={proxy.last_latency_ms} />
        <span className="truncate">
          {proxy.last_latency_ms != null && (
            <span className="tabular-nums">{proxy.last_latency_ms}ms</span>
          )}
          {proxy.last_latency_ms != null && place ? " · " : ""}
          {place}
        </span>
      </span>
    );
  };

  const proxyRemark = proxy?.name?.trim() || "";
  const fullProxyUrl = proxy
    ? `${proxy.protocol}://${proxy.host}:${proxy.port}`
    : "";
  const primaryEndpoint = proxy
    ? proxy.last_exit_ip || `${proxy.host}:${proxy.port}`
    : t("profiles.directProxy");
  const capsuleTitle = proxy
    ? proxyRemark
      ? proxy.last_exit_ip
        ? `${proxyRemark} · ${proxy.last_exit_ip} (${fullProxyUrl})`
        : `${proxyRemark} · ${fullProxyUrl}`
      : proxy.last_exit_ip
        ? `${proxy.last_exit_ip} (${fullProxyUrl})`
        : fullProxyUrl
    : t("profiles.directProxy");
  const hasCheckMetrics = Boolean(
    proxy &&
      (proxy.last_exit_ip != null ||
        proxy.last_latency_ms != null ||
        proxy.last_city ||
        proxy.last_country ||
        proxy.last_timezone)
  );

  // Reserve search + direct connection, then up to three two-line choices.
  // Use the unfiltered count so typing doesn't change the placement.
  const choiceHeight = 78 + Math.min(3, proxies.length) * 50;
  const desiredHeight = (hasCheckMetrics ? 160 : proxy ? 68 : 34) + choiceHeight;

  React.useLayoutEffect(() => {
    const trigger = triggerRef.current;
    if (!open || !trigger) return;
    detached.current = null;
    const scroll = trigger.closest<HTMLElement>(".glaze-scroll");
    if (!scroll || typeof IntersectionObserver === "undefined") return;
    const observer = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting) return;
      detached.current = scroll;
      // Do not leave the hidden search input focused during the exit animation.
      scroll.focus({ preventScroll: true });
      setOpen(false);
    });
    observer.observe(trigger);
    return () => observer.disconnect();
  }, [open]);

  // A checked proxy has a tall summary. Use the full window height beside
  // the trigger if neither vertical placement leaves room for several rows.
  React.useLayoutEffect(() => {
    const trigger = triggerRef.current;
    if (!open || !trigger) return;
    const update = () => {
      const rect = trigger.getBoundingClientRect();
      const scale = parseFloat(document.documentElement.style.zoom) || 1;
      const area = workspace?.getBoundingClientRect();
      const vertical = Math.max(
        rect.top - (area?.top ?? 0) - pickerPadding.top,
        (area?.bottom ?? window.innerHeight) - rect.bottom - pickerPadding.bottom
      );
      const horizontal = Math.max(
        rect.left - pickerPadding.left,
        window.innerWidth - rect.right - pickerPadding.right
      );
      setBeside(vertical < desiredHeight * scale && horizontal >= 260 * scale + 6);
    };
    update();
    window.addEventListener("resize", update);
    return () => window.removeEventListener("resize", update);
  }, [open, desiredHeight, workspace]);

  const handleCopyProxyUrl = async () => {
    if (!fullProxyUrl) return;
    try {
      await writeClipboardText(fullProxyUrl);
      setCopiedUrl(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedUrl(false);
      }, 1500);
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "warning" });
    }
  };

  const currentUsage = usageQuery.data;
  const fallbackBinding = proxy ? proxyBindings.get(proxy.id) : undefined;
  const currentSharedCount =
    currentUsage?.count ?? fallbackBinding?.profileIds.length ?? 0;
  const currentSharedNames =
    currentUsage?.profile_names ?? fallbackBinding?.profileNames ?? [];

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          disabled={disabled}
          ref={triggerRef}
          title={capsuleTitle}
          data-testid={`proxy-capsule-${profileId}`}
          className={cn(
            "cfm-press flex w-full min-w-0 max-w-full flex-col items-start overflow-hidden rounded-[var(--radius-sm)] border border-transparent px-1.5 py-1 text-left transition-colors",
            variant === "card" && "relative min-h-(--control-sm) w-fit justify-center rounded-full border-border-hairline bg-[var(--tint-subtle)] pl-3 pr-[28px]",
            "hover:bg-[var(--tint-hover)]",
            "data-[state=open]:bg-[var(--tint-hover)]",
            "disabled:cursor-not-allowed disabled:opacity-55"
          )}
        >
          {variant === "card" && (
            <ChevronDown aria-hidden="true" className="absolute right-2.5 top-1/2 size-[13px] -translate-y-1/2 text-text-secondary" />
          )}
          <span className="flex w-full min-w-0 items-center gap-1.5 text-[12px] leading-[1.5]">
            {proxy ? (
              <>
                {proxy.last_country ? (
                  <CountryFlag countryCode={proxy.last_country} />
                ) : (
                  <span
                    className={cn(
                      "h-1.5 w-1.5 shrink-0 rounded-full",
                      healthDotClass(proxy.health_status)
                    )}
                    aria-hidden="true"
                  />
                )}
                {proxyRemark ? (
                  <>
                    <span className="min-w-0 truncate font-medium text-text-primary">
                      {proxyRemark}
                    </span>
                    {proxy.last_exit_ip && (
                      <span className="hidden max-w-[55%] shrink-0 truncate font-mono text-[10.5px] tabular-nums text-text-muted lg:inline">
                        {proxy.last_exit_ip}
                      </span>
                    )}
                  </>
                ) : proxy.last_exit_ip ? (
                  <span className="min-w-0 truncate font-mono tabular-nums text-text-primary">
                    {proxy.last_exit_ip}
                  </span>
                ) : (
                  <span className="flex min-w-0 flex-1 whitespace-nowrap font-mono tabular-nums text-text-primary">
                    <span className="min-w-0 overflow-hidden text-ellipsis">{proxy.host}</span>{`:${proxy.port}`}
                  </span>
                )}
              </>
            ) : (
              <>
                <Globe className="h-3.5 w-3.5 shrink-0 text-text-muted" />
                <span className="min-w-0 truncate text-text-secondary">
                  {variant === "card" ? t("profiles.directShort") : primaryEndpoint}
                </span>
              </>
            )}
          </span>
          <span className="w-full min-w-0 truncate">
            {renderCapsuleSecondLine()}
          </span>
        </button>
      </PopoverTrigger>

      <PopoverContent
        side={beside ? "right" : "bottom"}
        align={beside ? "center" : "start"}
        collisionPadding={pickerPadding}
        hideWhenDetached
        onCloseAutoFocus={(event) => {
          if (!detached.current) return;
          event.preventDefault();
          if (document.activeElement === document.body) {
            detached.current.focus({ preventScroll: true });
          }
        }}
        className={cn(
          "cfm-profile-popover cfm-proxy-picker flex w-[320px] flex-col overflow-hidden p-0",
          // Keep the search field stationary when a long list narrows to one match.
          proxies.length >= 5 && "h-[var(--picker-height)]"
        )}
        data-testid="proxy-capsule-popover"
      >
        {/* Compact Current Proxy Summary */}
        <div
          className="shrink-0 overflow-y-auto overscroll-contain px-3 py-2.5"
          style={{ maxHeight: `max(64px, var(--picker-height) - ${choiceHeight}px)` }}
        >
          {proxy ? (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 flex-1 items-center gap-1.5">
                  <span
                    title={proxyRemark || `${proxy.host}:${proxy.port}`}
                    className="min-w-0 truncate text-[12.5px] font-semibold text-text-primary"
                  >
                    {proxyRemark || `${proxy.host}:${proxy.port}`}
                  </span>
                  <Badge
                    variant={healthBadgeVariant(proxy.health_status)}
                    className="shrink-0"
                  >
                    {t(`proxyPopover.status.${proxy.health_status}`)}
                  </Badge>
                </div>
                <Button
                  variant="secondary"
                  size="xs"
                  loading={checking}
                  onClick={() => void handleCheckNow()}
                  className="shrink-0"
                >
                  {!checking && <RefreshCw className="h-3 w-3" />}
                  {checking
                    ? t("proxyPopover.checking")
                    : t("proxyPopover.checkNow")}
                </Button>
              </div>

              <div className="flex min-w-0 items-center gap-1">
                <SimpleTooltip
                  content={
                    <span className="font-mono text-[10.5px] leading-4">
                      {fullProxyUrl}
                    </span>
                  }
                  side="top"
                >
                  <button
                    type="button"
                    onClick={() => void handleCopyProxyUrl()}
                    aria-label={`${t("common.copy")} ${fullProxyUrl}`}
                    className="flex min-w-0 flex-1 items-center gap-1.5 rounded-[5px] py-0.5 text-left font-mono text-[11px] leading-[16px] tabular-nums text-text-secondary transition-colors hover:text-text-primary focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-border-strong"
                  >
                    <span className="flex min-w-0 flex-1 whitespace-nowrap">
                      <span className="min-w-0 overflow-hidden text-ellipsis">{`${proxy.protocol}://${proxy.host}`}</span>{`:${proxy.port}`}
                    </span>
                    {copiedUrl ? (
                      <Check
                        aria-hidden="true"
                        className="h-3 w-3 shrink-0 text-status-ok"
                      />
                    ) : (
                      <Copy
                        aria-hidden="true"
                        className="h-3 w-3 shrink-0 text-text-muted"
                      />
                    )}
                  </button>
                </SimpleTooltip>
              </div>

              {hasCheckMetrics && (
                <div className="grid grid-cols-2 gap-x-3.5 gap-y-2.5 rounded-[var(--radius-md)] bg-[var(--tint-subtle)] px-3 py-2.5">
                  <div className="min-w-0">
                    <div className="text-[10.5px] leading-[15px] text-text-muted">
                      {t("proxyPopover.exitIp")}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11.5px] leading-[16px] tabular-nums text-text-primary">
                      {proxy.last_exit_ip ?? "—"}
                    </div>
                  </div>
                  <div className="min-w-0">
                    <div className="text-[10.5px] leading-[15px] text-text-muted">
                      {t("proxyPopover.latency")}
                    </div>
                    <div className="mt-0.5 truncate text-[11.5px] leading-[16px] tabular-nums text-text-primary">
                      {proxy.last_latency_ms != null
                        ? `${proxy.last_latency_ms}ms`
                        : "—"}
                    </div>
                  </div>
                  <div className="min-w-0">
                    <div className="text-[10.5px] leading-[15px] text-text-muted">
                      {t("proxyPopover.location")}
                    </div>
                    <div className="mt-0.5 flex min-w-0 items-center gap-1.5 text-[11.5px] leading-[16px] text-text-primary">
                      {proxy.last_country ? (
                        <CountryFlag countryCode={proxy.last_country} />
                      ) : null}
                      <span className="truncate">
                        {[proxy.last_city, proxy.last_country]
                          .filter(Boolean)
                          .join(", ") || "—"}
                      </span>
                    </div>
                  </div>
                  <div className="min-w-0">
                    <div className="text-[10.5px] leading-[15px] text-text-muted">
                      {t("proxyPopover.timezone")}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11.5px] leading-[16px] text-text-primary">
                      {proxy.last_timezone ?? "—"}
                    </div>
                  </div>
                </div>
              )}

              {currentSharedCount >= 2 && (
                <div className="flex items-start gap-1.5 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-2 py-1 text-[10.5px] leading-4 text-status-warn">
                  <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                  <span className="[overflow-wrap:anywhere]">
                    {t("proxyPopover.sharedWarning", {
                      count: currentSharedCount,
                      names: currentSharedNames.join(", "),
                    })}
                  </span>
                </div>
              )}
            </div>
          ) : (
            <p className="text-[11.5px] text-text-secondary">
              {t("proxyPopover.noProxyAssigned")}
            </p>
          )}
        </div>

        {/* Compact Search Input */}
        <div className="shrink-0 px-2 py-1.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-muted" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label={t("proxyPopover.switchProxy")}
              placeholder={t("proxyPopover.searchPlaceholder")}
              className="h-7 pl-8 text-[12px]"
            />
          </div>
        </div>

        <ProxyOptions>
          {showDirectOption && (
            <button
              type="button"
              disabled={assigningId !== null}
              onClick={() => void handleAssign(null)}
              className={cn(
                "flex w-full items-center justify-between gap-2 rounded-[var(--radius-sm)] px-2 py-1.5 text-left text-[12px] transition-colors",
                "hover:bg-bg-surface-hover",
                proxy === null && "bg-bg-surface-subtle font-medium"
              )}
            >
              <span className="flex min-w-0 items-center gap-2">
                <Globe className="h-3.5 w-3.5 shrink-0 text-text-muted" />
                <span className="truncate text-text-primary">
                  {t("proxyPopover.directOption")}
                </span>
              </span>
              {proxy === null && (
                <Check className="h-3.5 w-3.5 shrink-0 text-accent" />
              )}
            </button>
          )}

          <ProxyRows items={filteredProxies}>{(item) => {
            const isSelected = proxy?.id === item.id;
            const binding = proxyBindings.get(item.id);
            const boundIds = binding?.profileIds ?? [];
            const otherBoundCount = boundIds.filter(
              (id) => id !== profileId
            ).length;
            const totalBoundCount = boundIds.length;

            return (
              <button
                key={item.id}
                type="button"
                disabled={assigningId !== null}
                onClick={() => void handleAssign(item.id)}
                className={cn(
                  "mt-0.5 flex w-full items-center justify-between gap-2 rounded-[var(--radius-sm)] px-2 py-1.5 text-left transition-colors",
                  "hover:bg-[var(--tint-hover)]",
                  isSelected && "bg-[var(--tint-subtle)]"
                )}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5 text-[12px]">
                    <span
                      className={cn(
                        "h-1.5 w-1.5 shrink-0 rounded-full",
                        healthDotClass(item.health_status)
                      )}
                      aria-hidden="true"
                    />
                    {item.last_country && (
                      <CountryFlag countryCode={item.last_country} />
                    )}
                    <span className="truncate font-medium text-text-primary">
                      {item.name || `${item.host}:${item.port}`}
                    </span>
                  </div>
                  <div className="mt-0.5 flex min-w-0 items-center gap-1.5 pl-3.5 text-[11px] text-text-secondary">
                    {item.last_exit_ip ? (
                      <span className="truncate font-mono tabular-nums">
                        {item.last_exit_ip}
                      </span>
                    ) : (
                      <span className="flex min-w-0 whitespace-nowrap font-mono tabular-nums">
                        <span className="min-w-0 overflow-hidden text-ellipsis">{item.host}</span>{`:${item.port}`}
                      </span>
                    )}
                    {item.last_latency_ms != null && (
                      <span className="shrink-0 tabular-nums text-text-muted">
                        · {item.last_latency_ms}ms
                      </span>
                    )}
                    {(item.last_city || item.last_country) && (
                      <span className="truncate text-text-muted">
                        · {item.last_city || item.last_country}
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-1.5">
                  {otherBoundCount >= 1 && (
                    <Badge variant="warn" className="tabular-nums">
                      {t("proxyPopover.sharedCount", {
                        count: totalBoundCount,
                      })}
                    </Badge>
                  )}
                  {isSelected && (
                    <Check className="h-3.5 w-3.5 shrink-0 text-accent" />
                  )}
                </div>
              </button>
            );
          }}</ProxyRows>

          {!showDirectOption && filteredProxies.length === 0 && (
            <div className="px-2 py-4 text-center text-[12px] text-text-muted">
              {t("proxyPopover.noMatchingProxies")}
            </div>
          )}
        </ProxyOptions>
      </PopoverContent>
    </Popover>
  );
});
