import * as React from "react";
import { cn } from "@/lib/cn";

export type BadgeVariant = "neutral" | "accent" | "ok" | "warn" | "danger";

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
  mono?: boolean;
}

const badgeVariants: Record<BadgeVariant, string> = {
  neutral:
    "bg-[var(--tint-subtle)] text-text-secondary border border-transparent",
  accent: "bg-accent-subtle text-accent-text border border-transparent",
  ok: "bg-status-ok-bg text-status-ok border border-transparent",
  warn: "bg-status-warn-bg text-status-warn border border-transparent",
  danger: "bg-status-danger-bg text-status-danger border border-transparent",
};

export function Badge({
  className,
  variant = "neutral",
  mono = false,
  ...props
}: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-[var(--radius-sm)] px-1.5 py-0.5 text-[11px] font-medium leading-4 whitespace-nowrap",
        badgeVariants[variant],
        mono && "font-mono tabular-nums",
        className
      )}
      {...props}
    />
  );
}
