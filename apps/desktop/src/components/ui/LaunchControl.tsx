import { useEffect, useRef, useState } from "react";
import { useSlowAction } from "./LoadingStatus";
import { Download, Play, Square } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { ProfileRuntimeStatus } from "@/lib/api";
import { cn } from "@/lib/cn";
import { SimpleTooltip } from "./Tooltip";

export interface LaunchControlProps {
  profileId: string;
  status: ProfileRuntimeStatus;
  openLabel: string;
  stopLabel: string;
  busyLabel: string;
  installHint?: string;
  disabled?: boolean;
  /** `"sculpted"` renders a raised neutral action (for cards). */
  variant?: "pill" | "sculpted";
  onLaunch: () => void;
  onStop: () => void;
}

function Elapsed() {
  const { t } = useTranslation();
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = performance.now();
    function update() {
      setSeconds(Math.floor((performance.now() - start) / 1000));
      timer = setTimeout(update, 1000);
    }
    let timer = setTimeout(update, 3000);
    return () => clearTimeout(timer);
  }, []);
  return seconds ? <span className="ml-1 tabular-nums">{t("profiles.elapsed", { seconds })}</span> : null;
}

export function LaunchControl({
  profileId,
  status,
  openLabel,
  stopLabel,
  busyLabel,
  installHint,
  disabled = false,
  variant = "pill",
  onLaunch,
  onStop,
}: LaunchControlProps) {
  const { t } = useTranslation();
  const busy = status === "checking_proxy" || status === "starting" || status === "stopping";
  const stopping = status === "running" || status === "stopping";
  const progress = useSlowAction(busy, 500);
  const previous = useRef(openLabel);
  useEffect(() => {
    if (!busy) previous.current = openLabel;
  }, [busy, openLabel]);
  const controlSize =
    variant === "sculpted"
      ? "cfm-launch h-(--control-sm) min-w-[76px] justify-center rounded-full text-[12px]"
      : "cfm-launch h-(--control-sm)";
  if (status === "external_running") {
    return (
      <SimpleTooltip content={t("profiles.externalRunningHint")}>
        <span
          role="status"
          tabIndex={0}
          aria-label={t("profiles.externalRunningHint")}
          data-testid={`external-running-${profileId}`}
          className={cn(
            "inline-flex shrink-0 items-center rounded-full bg-status-warn-bg px-2.5 text-[11.5px] font-medium text-status-warn",
            controlSize
          )}
        >
          {t("profiles.status.external_running")}
        </span>
      </SimpleTooltip>
    );
  }
  if (!stopping && !busy && installHint) {
    const label = variant === "sculpted" ? t("profiles.installKernel") : t("profileDrawer.installKernelLink");
    return (
      <SimpleTooltip content={installHint}>
        <button
          type="button"
          data-testid={`install-kernel-${profileId}`}
          aria-label={`${label} · ${installHint}`}
          disabled={disabled}
          onClick={onLaunch}
          className={cn(
            "cfm-press inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-[11.5px] font-medium disabled:opacity-45",
            variant === "sculpted"
              ? "cfm-pill-lifted px-3.5 font-semibold text-text-primary"
              : "cfm-pill-lifted rounded-[var(--radius-sm)] px-2 text-text-primary hover:bg-bg-surface-hover",
            controlSize
          )}
        >
          <Download aria-hidden="true" className="h-3 w-3" />
          {label}
        </button>
      </SimpleTooltip>
    );
  }

  const action = stopping ? "stop-btn" : "launch-btn";
  const Icon = stopping ? Square : Play;
  return (
    <button
      type="button"
      data-testid={`${busy ? "launch-busy" : action}-${profileId}`}
      disabled={disabled && !busy}
      aria-disabled={busy || undefined}
      aria-busy={busy || undefined}
      aria-label={busy ? busyLabel : undefined}
      title={busy ? busyLabel : undefined}
      onClick={busy ? undefined : stopping ? onStop : onLaunch}
      className={cn(
        "cfm-press inline-flex min-w-0 max-w-full shrink-0 items-center gap-1.5 whitespace-nowrap text-[11.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45",
        variant === "sculpted"
          ? "cfm-pill-lifted px-3.5 font-semibold text-text-primary"
          : "cfm-pill-lifted rounded-[var(--radius-sm)] px-2.5 text-text-primary hover:bg-bg-surface-hover",
        stopping && "bg-status-ok-bg text-status-ok hover:bg-status-danger-bg hover:text-status-danger",
        busy && "cursor-wait",
        controlSize
      )}
    >
      <span aria-hidden className="relative grid size-2.5 shrink-0 place-items-center">
        <Icon className={cn("size-2.5 fill-current", !stopping && "translate-x-[0.5px] opacity-90")} />
        {progress && <span className="cfm-spin-slow absolute -inset-1 rounded-full border border-current border-r-transparent" />}
      </span>
      <span className="truncate">
        {stopping ? stopLabel : busy ? previous.current : openLabel}
        {busy && <Elapsed />}
      </span>
    </button>
  );
}
