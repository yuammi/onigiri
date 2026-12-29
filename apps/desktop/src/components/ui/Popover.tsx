import { WorkspaceBoundary } from "./WorkspaceBoundary";
import * as React from "react";
import { Popover as RadixPopover } from "radix-ui";
import { cn } from "@/lib/cn";

export const Popover = RadixPopover.Root;
export const PopoverTrigger = RadixPopover.Trigger;
export const PopoverAnchor = RadixPopover.Anchor;
export const PopoverClose = RadixPopover.Close;

export const PopoverContent = React.forwardRef<
  React.ComponentRef<typeof RadixPopover.Content>,
  React.ComponentPropsWithoutRef<typeof RadixPopover.Content>
>(({ className, align = "start", sideOffset = 6, collisionPadding = 12, ...props }, ref) => (
  <RadixPopover.Portal>
    <RadixPopover.Content
      ref={ref}
      align={align}
      sideOffset={sideOffset}
      collisionBoundary={React.useContext(WorkspaceBoundary)}
      collisionPadding={collisionPadding}
      className={cn(
        "cfm-popover cfm-bounded-popover overflow-y-auto overscroll-contain cfm-material-popover origin-[var(--radix-popover-content-transform-origin)] z-50 w-80 rounded-[var(--radius-popover)] border border-border-hairline p-3 text-text-primary shadow-popover outline-none",
        className
      )}
      {...props}
    />
  </RadixPopover.Portal>
));
PopoverContent.displayName = "PopoverContent";
