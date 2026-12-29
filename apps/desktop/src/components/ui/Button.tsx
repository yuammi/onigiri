import { useSlowAction } from "./LoadingStatus";
import * as React from "react";
import { Loader2 } from "lucide-react";
import { cn } from "@/lib/cn";

export type ButtonVariant =
  | "primary"
  | "secondary"
  | "soft"
  | "ghost"
  | "danger"
  | "danger-outline"
  | "warning";

export type ButtonSize = "xs" | "sm" | "md" | "icon" | "toolbar";

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

const variantClasses: Record<ButtonVariant, string> = {
  primary:
    "cfm-cta-sculpted border border-transparent disabled:opacity-45",
  secondary:
    "cfm-pill-lifted text-text-primary border border-transparent hover:bg-bg-surface-hover disabled:opacity-45",
  soft:
    "bg-[var(--tint-hover)] text-text-primary border border-transparent hover:bg-[var(--tint-active)] disabled:opacity-45",
  ghost:
    "bg-transparent text-text-secondary border border-transparent hover:bg-[var(--tint-subtle)] hover:text-text-primary disabled:opacity-45",
  danger:
    "bg-status-danger text-text-inverse border border-transparent hover:opacity-90 disabled:opacity-45",
  "danger-outline":
    "bg-status-danger-bg text-status-danger border border-transparent hover:bg-status-danger/20 disabled:opacity-45",
  warning:
    "bg-status-warn-bg text-status-warn border border-transparent hover:bg-status-warn/20 disabled:opacity-45",
};

const sizeClasses: Record<ButtonSize, string> = {
  xs: "h-(--control-xs) px-2.5 text-[11.5px] gap-1 rounded-[var(--radius-sm)]",
  sm: "h-(--control-sm) px-3 text-[12px] gap-1.5 rounded-[var(--radius-md)]",
  md: "h-(--control-md) px-3.5 text-[12.5px] gap-1.5 rounded-[var(--radius-md)]",
  toolbar: "h-(--control-toolbar) rounded-full px-4 text-[12.5px] gap-1.5",
  icon: "size-(--control-sm) p-0 rounded-[var(--radius-md)]",
};

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      className,
      variant = "secondary",
      size = "md",
      loading = false,
      disabled,
      type = "button",
      children,
      ...props
    },
    ref
  ) => {
    const showSpinner = useSlowAction(loading);
    return (
      <button
        ref={ref}
        type={type}
        disabled={disabled || loading}
        aria-busy={loading || undefined}
        className={cn(
          "cfm-press relative inline-flex shrink-0 items-center justify-center font-medium whitespace-nowrap select-none disabled:cursor-not-allowed",
          variantClasses[variant],
          sizeClasses[size],
          className
        )}
        {...props}
      >
        {showSpinner ? (
          <>
            <span className="inline-flex items-center gap-[inherit] opacity-0">{children}</span>
            <Loader2 aria-hidden="true" className="absolute size-3.5 motion-safe:animate-spin" />
          </>
        ) : children}
      </button>
    );
  }
);
Button.displayName = "Button";
