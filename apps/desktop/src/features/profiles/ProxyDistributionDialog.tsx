import { useWork } from "@/features/work/context";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Shuffle } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  CountryFlag,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui";
import { api, type ProfileListItem, type ProxyNode } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export type ProxyDistMode = "unique" | "round_robin";

export interface ProxyDistPair {
  profileId: string;
  proxyId: string;
}

export interface ProxyDistPlan {
  pairs: ProxyDistPair[];
  unpairedCount: number;
  unusedProxyCount: number;
}

export interface ProxyDistributionDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profiles: readonly ProfileListItem[];
  proxies: readonly ProxyNode[];
  onApplied?: () => void;
}

const DIST_MODES: readonly ProxyDistMode[] = ["unique", "round_robin"];

export function computeProxyDistribution(
  profileIds: readonly string[],
  proxyIds: readonly string[],
  mode: ProxyDistMode
): ProxyDistPlan {
  if (profileIds.length === 0 || proxyIds.length === 0) {
    return {
      pairs: [],
      unpairedCount: profileIds.length,
      unusedProxyCount: proxyIds.length,
    };
  }

  const pairs: ProxyDistPair[] = [];
  const usedProxyIds = new Set<string>();
  const limit =
    mode === "unique"
      ? Math.min(profileIds.length, proxyIds.length)
      : profileIds.length;

  for (let i = 0; i < limit; i += 1) {
    const proxyId = proxyIds[i % proxyIds.length];
    pairs.push({ profileId: profileIds[i], proxyId });
    usedProxyIds.add(proxyId);
  }

  return {
    pairs,
    unpairedCount: profileIds.length - pairs.length,
    unusedProxyCount: proxyIds.length - usedProxyIds.size,
  };
}

function toggleIdInSet(
  setter: React.Dispatch<React.SetStateAction<Set<string>>>,
  id: string
): void {
  setter((prev) => {
    const next = new Set(prev);
    if (next.has(id)) {
      next.delete(id);
    } else {
      next.add(id);
    }
    return next;
  });
}

function pruneRemovedIds(
  prev: Set<string>,
  validIds: ReadonlySet<string>
): Set<string> {
  let removed = false;
  for (const id of prev) {
    if (!validIds.has(id)) {
      removed = true;
      break;
    }
  }
  if (!removed) {
    return prev;
  }
  const next = new Set<string>();
  for (const id of prev) {
    if (validIds.has(id)) {
      next.add(id);
    }
  }
  return next;
}

function formatProxyLabel(proxy: ProxyNode): string {
  return proxy.name || `${proxy.host}:${proxy.port}`;
}

export function ProxyDistributionDialog({
  open,
  onOpenChange,
  profiles,
  proxies,
  onApplied,
}: ProxyDistributionDialogProps) {
  const { t } = useTranslation();
  const work = useWork();
  const selectionPill = useSelectionPill();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const wasOpenRef = React.useRef(false);
  const [selectedProfileIds, setSelectedProfileIds] = React.useState<
    Set<string>
  >(() => new Set());
  const [selectedProxyIds, setSelectedProxyIds] = React.useState<Set<string>>(
    () => new Set()
  );
  const [mode, setMode] = React.useState<ProxyDistMode>("unique");
  const [busy, setBusy] = React.useState(false);

  // Snapshot safe defaults ONLY on the closed -> open rising edge so
  // background refetches of `profiles` or `proxies` never clobber edits.
  React.useEffect(() => {
    const risingEdge = !wasOpenRef.current && open;
    wasOpenRef.current = open;
    if (!risingEdge) return;

    const unroutedIds = profiles
      .filter((p) => !p.proxy_id)
      .map((p) => p.id);
    const healthyProxies = proxies.filter((px) => px.health_status !== "error");
    const initialProxies = healthyProxies.length > 0 ? healthyProxies : proxies;

    setSelectedProfileIds(new Set(unroutedIds));
    setSelectedProxyIds(new Set(initialProxies.map((px) => px.id)));
    setMode("unique");
    setBusy(false);
  }, [open, profiles, proxies]);

  // While open, drop only IDs that disappeared from `profiles` or `proxies`
  // without altering surviving selections.
  React.useEffect(() => {
    if (!open) return;

    const validProfileIds = new Set(profiles.map((p) => p.id));
    setSelectedProfileIds((prev) => pruneRemovedIds(prev, validProfileIds));

    const validProxyIds = new Set(proxies.map((px) => px.id));
    setSelectedProxyIds((prev) => pruneRemovedIds(prev, validProxyIds));
  }, [open, profiles, proxies]);

  const orderedProfileIds = React.useMemo(
    () => profiles.filter((p) => selectedProfileIds.has(p.id)).map((p) => p.id),
    [profiles, selectedProfileIds]
  );

  const orderedProxyIds = React.useMemo(
    () => proxies.filter((px) => selectedProxyIds.has(px.id)).map((px) => px.id),
    [proxies, selectedProxyIds]
  );

  const plan = React.useMemo(
    () => computeProxyDistribution(orderedProfileIds, orderedProxyIds, mode),
    [orderedProfileIds, orderedProxyIds, mode]
  );

  const profileMap = React.useMemo(
    () => new Map(profiles.map((p) => [p.id, p])),
    [profiles]
  );

  const proxyMap = React.useMemo(
    () => new Map(proxies.map((px) => [px.id, px])),
    [proxies]
  );

  const allProfilesSelected =
    profiles.length > 0 && orderedProfileIds.length === profiles.length;
  const allProxiesSelected =
    proxies.length > 0 && orderedProxyIds.length === proxies.length;

  const handleApply = async () => {
    if (plan.pairs.length === 0 || busy) return;

    if (work) {
      work.submit(plan.pairs.map(({profileId,proxyId}) => ({
        kind: "edit", id: profileId, revision: profileMap.get(profileId)!.revision, patch: { proxy_id: proxyId }
      })), plan.pairs.map(p => profileMap.get(p.profileId)!.name));
      onOpenChange(false);
      onApplied?.();
      return;
    }
    setBusy(true);
    let succeeded = 0;
    let failed = 0;
    let firstError: unknown = null;

    try {
      for (const pair of plan.pairs) {
        try {
          await api.assignProfileProxy(pair.profileId, pair.proxyId);
          succeeded += 1;
        } catch (err) {
          if (failed === 0) {
            firstError = err;
          }
          failed += 1;
        }
      }

      if (succeeded > 0) {
        const keys = [
          queryKeys.profilesAll,
          queryKeys.proxies,
          queryKeys.proxyUsageAll,
          queryKeys.bootstrap,
        ];
        for (const key of keys) {
          void queryClient.invalidateQueries({ queryKey: key });
        }
      }

      if (failed === 0) {
        pushToast({
          message: t("profiles.proxyDist.appliedToast", { count: succeeded }),
          tone: "success",
        });
        onApplied?.();
        onOpenChange(false);
      } else if (succeeded > 0) {
        pushToast({
          message: t("profiles.proxyDist.partialToast", {
            succeeded,
            failed,
            error: formatAppError(t, firstError),
          }),
          tone: "warning",
        });
        onApplied?.();
        onOpenChange(false);
      } else {
        pushToast({
          message: formatAppError(t, firstError),
          tone: "danger",
        });
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!busy) {
          onOpenChange(nextOpen);
        }
      }}
    >
      <DialogContent
        className="h-[600px] max-w-[580px]"
        closeLabel={t("common.close")}
        data-testid="proxy-distribution-dialog"
      >
        <DialogHeader className="shrink-0">
          <div className="flex items-center gap-2">
            <Shuffle className="h-4 w-4 text-text-secondary" />
            <DialogTitle>{t("profiles.proxyDist.title")}</DialogTitle>
          </div>
          <DialogDescription>
            {t("profiles.proxyDist.description")}
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="min-h-0 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div
              role="radiogroup"
              aria-label={t("profiles.proxyDist.modeLabel")}
              className="inline-flex cfm-segments"
            >
              {DIST_MODES.map((distMode) => (
                <button
                  key={distMode}
                  type="button"
                  role="radio"
                  aria-checked={mode === distMode}
                  data-testid={`proxy-dist-mode-${distMode}`}
                  onClick={() => setMode(distMode)}
                  className={cn(
                    "relative isolate",
                    "h-6 rounded-full px-3 text-[11.5px] font-medium transition-colors",
                    mode === distMode
                      ? "text-text-primary"
                      : "text-text-secondary hover:text-text-primary"
                  )}
                >
                  {mode === distMode && selectionPill}
                  {t(`profiles.proxyDist.modes.${distMode}`)}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px] tabular-nums">
              <Badge variant="ok" data-testid="proxy-dist-paired-count">
                {t("profiles.proxyDist.paired", { count: plan.pairs.length })}
              </Badge>
              {plan.unpairedCount > 0 && (
                <Badge variant="warn" data-testid="proxy-dist-unpaired-count">
                  {t("profiles.proxyDist.unpaired", {
                    count: plan.unpairedCount,
                  })}
                </Badge>
              )}
              {plan.unusedProxyCount > 0 && (
                <Badge variant="neutral">
                  {t("profiles.proxyDist.unusedProxies", {
                    count: plan.unusedProxyCount,
                  })}
                </Badge>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {/* Target Profiles column */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11.5px] font-medium text-text-secondary">
                <span>
                  {t("profiles.proxyDist.profilesCol")} (
                  {orderedProfileIds.length}/{profiles.length})
                </span>
                {profiles.length > 0 && (
                  <button
                    type="button"
                    onClick={() =>
                      setSelectedProfileIds(
                        new Set(
                          allProfilesSelected ? [] : profiles.map((p) => p.id)
                        )
                      )
                    }
                    className="text-[11px] text-accent hover:underline"
                  >
                    {allProfilesSelected
                      ? t("common.clear")
                      : t("profiles.dock.selectAll")}
                  </button>
                )}
              </div>

              <div
                className={cn(
                  "max-h-36 space-y-1 overflow-auto rounded-[var(--radius-md)]",
                  "border border-border-hairline bg-bg-surface-subtle/40 p-2"
                )}
              >
                {profiles.map((profile) => (
                  <label
                    key={profile.id}
                    className="flex cursor-pointer items-center justify-between gap-2 text-[11.5px] text-text-primary"
                  >
                    <span className="flex min-w-0 items-center gap-1.5">
                      <input
                        type="checkbox"
                        data-testid={`proxy-dist-profile-${profile.id}`}
                        checked={selectedProfileIds.has(profile.id)}
                        onChange={() =>
                          toggleIdInSet(setSelectedProfileIds, profile.id)
                        }
                        className="h-3.5 w-3.5 shrink-0 rounded-[var(--radius-sm)] accent-accent"
                      />
                      <span className="truncate">{profile.name}</span>
                    </span>
                    {profile.proxy_id && (
                      <Badge
                        variant="neutral"
                        className="shrink-0 text-[9.5px]"
                      >
                        {t("profiles.proxyDist.hasProxyBadge")}
                      </Badge>
                    )}
                  </label>
                ))}
              </div>
            </div>

            {/* Proxy Pool column */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11.5px] font-medium text-text-secondary">
                <span>
                  {t("profiles.proxyDist.proxiesCol")} ({orderedProxyIds.length}
                  /{proxies.length})
                </span>
                {proxies.length > 0 && (
                  <button
                    type="button"
                    onClick={() =>
                      setSelectedProxyIds(
                        new Set(
                          allProxiesSelected ? [] : proxies.map((px) => px.id)
                        )
                      )
                    }
                    className="text-[11px] text-accent hover:underline"
                  >
                    {allProxiesSelected
                      ? t("common.clear")
                      : t("profiles.dock.selectAll")}
                  </button>
                )}
              </div>

              <div
                className={cn(
                  "max-h-36 space-y-1 overflow-auto rounded-[var(--radius-md)]",
                  "border border-border-hairline bg-bg-surface-subtle/40 p-2"
                )}
              >
                {proxies.length === 0 ? (
                  <p className="py-3 text-center text-[11.5px] text-text-muted">
                    {t("proxies.emptyTitle")}
                  </p>
                ) : (
                  proxies.map((proxy) => (
                    <label
                      key={proxy.id}
                      className="flex cursor-pointer items-center gap-1.5 text-[11.5px] text-text-primary"
                    >
                      <input
                        type="checkbox"
                        data-testid={`proxy-dist-proxy-${proxy.id}`}
                        checked={selectedProxyIds.has(proxy.id)}
                        onChange={() =>
                          toggleIdInSet(setSelectedProxyIds, proxy.id)
                        }
                        className="h-3.5 w-3.5 shrink-0 rounded-[var(--radius-sm)] accent-accent"
                      />
                      {proxy.last_country && (
                        <CountryFlag countryCode={proxy.last_country} />
                      )}
                      <span className="truncate">
                        {formatProxyLabel(proxy)}
                      </span>
                    </label>
                  ))
                )}
              </div>
            </div>
          </div>

          {plan.pairs.length > 0 && (
            <div
              data-testid="proxy-dist-preview"
              className={cn(
                "max-h-32 overflow-auto rounded-[var(--radius-md)]",
                "border border-border-hairline bg-bg-surface p-2 text-[11px]"
              )}
            >
              {plan.pairs.map((pair) => {
                const profile = profileMap.get(pair.profileId);
                const proxy = proxyMap.get(pair.proxyId);
                return (
                  <div
                    key={pair.profileId}
                    className="flex items-center justify-between gap-2 py-0.5"
                  >
                    <span className="truncate font-medium text-text-primary">
                      {profile?.name ?? pair.profileId}
                    </span>
                    <span className="shrink-0 font-mono text-text-secondary">
                      → {proxy ? formatProxyLabel(proxy) : pair.proxyId}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </DialogBody>

        <DialogFooter className="shrink-0">
          <Button
            variant="secondary"
            size="sm"
            disabled={busy}
            onClick={() => onOpenChange(false)}
          >
            {t("common.cancel")}
          </Button>
          <Button
            variant="primary"
            size="sm"
            data-testid="proxy-dist-apply-btn"
            disabled={plan.pairs.length === 0}
            loading={busy}
            onClick={() => void handleApply()}
          >
            {t("profiles.proxyDist.applyBtn", { count: plan.pairs.length })}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
