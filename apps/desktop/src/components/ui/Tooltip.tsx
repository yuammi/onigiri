import { WorkspaceBoundary } from "./WorkspaceBoundary";
import * as React from "react";
import { Tooltip as RadixTooltip } from "radix-ui";
import { cn } from "@/lib/cn";

export const TooltipProvider = RadixTooltip.Provider;
export const Tooltip = RadixTooltip.Root;
export const TooltipTrigger = RadixTooltip.Trigger;

export const TooltipContent = React.forwardRef<
  React.ComponentRef<typeof RadixTooltip.Content>,
  React.ComponentPropsWithoutRef<typeof RadixTooltip.Content>
>(({ className, sideOffset = 8, ...props }, ref) => (
  <RadixTooltip.Portal>
    <RadixTooltip.Content
      ref={ref}
      sideOffset={sideOffset}
      collisionBoundary={React.useContext(WorkspaceBoundary)}
      collisionPadding={16}
      className={cn(
        "cfm-tooltip cfm-material-popover origin-[var(--radix-tooltip-content-transform-origin)] z-[80] max-w-[min(300px,var(--radix-tooltip-content-available-width))] rounded-[var(--radius-sm)] border border-border-hairline px-2.5 py-1 text-[11.5px] leading-[1.6] text-text-primary shadow-popover [overflow-wrap:anywhere]",
        className
      )}
      {...props}
    />
  </RadixTooltip.Portal>
));
TooltipContent.displayName = "TooltipContent";

export interface SimpleTooltipProps {
  content: React.ReactNode;
  children: React.ReactNode;
  side?: "top" | "right" | "bottom" | "left";
  disabled?: boolean;
}

export function SimpleTooltip({
  content,
  children,
  side = "top",
  disabled = false,
}: SimpleTooltipProps) {
  if (disabled || !content) {
    return <>{children}</>;
  }
  return (
    <Tooltip>
      <TooltipTrigger asChild>{children}</TooltipTrigger>
      <TooltipContent side={side}>{content}</TooltipContent>
    </Tooltip>
  );
}
