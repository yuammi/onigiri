import { cn } from "@/lib/cn";

export interface SignalBarsProps {
  latencyMs?: number | null;
  failed?: boolean;
  className?: string;
}

function resolveSignalLevel(
  latencyMs?: number | null,
  failed?: boolean
): { bars: number; tone: "ok" | "warn" | "danger" | "idle" } {
  if (failed) return { bars: 0, tone: "danger" };
  if (latencyMs === null || latencyMs === undefined || latencyMs < 0) {
    return { bars: 0, tone: "idle" };
  }
  if (latencyMs <= 90) return { bars: 4, tone: "ok" };
  if (latencyMs <= 180) return { bars: 3, tone: "ok" };
  if (latencyMs <= 320) return { bars: 2, tone: "warn" };
  return { bars: 1, tone: "warn" };
}

const BAR_HEIGHTS = [3.5, 5.5, 8, 10.5] as const;

const toneFill: Record<"ok" | "warn" | "danger" | "idle", string> = {
  ok: "bg-status-ok",
  warn: "bg-status-warn",
  danger: "bg-status-danger",
  idle: "bg-status-idle",
};

/**
 * 4-bar cellular-style latency strength indicator for proxy & profile rows.
 */
export function SignalBars({
  latencyMs,
  failed = false,
  className,
}: SignalBarsProps) {
  const { bars, tone } = resolveSignalLevel(latencyMs, failed);

  return (
    <span
      aria-hidden="true"
      data-signal-bars={bars}
      className={cn("inline-flex h-[11px] items-end gap-[1.5px] shrink-0", className)}
    >
      {BAR_HEIGHTS.map((height, index) => {
        const active = index < bars;
        return (
          <span
            key={height}
            style={{ height: `${height}px` }}
            className={cn(
              "w-[2px] rounded-[0.75px] transition-colors",
              active ? toneFill[tone] : "bg-[var(--tint-active)]"
            )}
          />
        );
      })}
    </span>
  );
}
