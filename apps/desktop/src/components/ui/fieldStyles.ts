import { cn } from "@/lib/cn";

/** Text fields and select triggers share the same surface and state feedback. */
export function fieldStyles({ soft = true, error = false, multiline = false } = {}) {
  return cn(
    "cfm-field w-full rounded-[var(--radius-md)] border px-3 text-[12.5px] text-text-primary",
    "transition-colors disabled:cursor-not-allowed disabled:opacity-50",
    multiline ? "min-h-[80px] resize-y py-2.5 leading-relaxed" : "h-(--control-md)",
    error
      ? [
          "border-status-danger focus-visible:border-status-danger focus-visible:bg-bg-surface",
          soft ? "bg-status-danger-bg/45" : "bg-bg-surface",
        ]
      : [
          "bg-[var(--tint-input)] hover:bg-[var(--tint-input-hover)] focus-visible:border-border-strong focus-visible:bg-bg-surface",
          "data-[state=open]:border-border-strong data-[state=open]:bg-bg-surface",
          soft ? "border-transparent" : "border-border-hairline hover:border-border-strong",
        ]
  );
}
