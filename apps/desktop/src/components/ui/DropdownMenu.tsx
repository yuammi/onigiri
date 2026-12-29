import { WorkspaceBoundary } from "./WorkspaceBoundary";
import * as React from "react";
import { DropdownMenu as RadixDropdownMenu } from "radix-ui";
import { cn } from "@/lib/cn";

export const DropdownMenu = RadixDropdownMenu.Root;
export const DropdownMenuTrigger = RadixDropdownMenu.Trigger;
export const DropdownMenuGroup = RadixDropdownMenu.Group;
export const DropdownMenuPortal = RadixDropdownMenu.Portal;

export const DropdownMenuContent = React.forwardRef<
  React.ComponentRef<typeof RadixDropdownMenu.Content>,
  React.ComponentPropsWithoutRef<typeof RadixDropdownMenu.Content>
>(({ className, sideOffset = 4, align = "end", collisionPadding = 10, ...props }, ref) => (
  <RadixDropdownMenu.Portal>
    <RadixDropdownMenu.Content
      ref={ref}
      align={align}
      sideOffset={sideOffset}
      collisionBoundary={React.useContext(WorkspaceBoundary)}
      collisionPadding={collisionPadding}
      className={cn(
        "cfm-popover cfm-material-popover cfm-dropdown-menu origin-[var(--radix-dropdown-menu-content-transform-origin)] z-50 min-w-[180px] overflow-y-auto overflow-x-hidden rounded-[var(--radius-popover)] border border-border-hairline p-1 text-text-primary shadow-popover",
        className
      )}
      {...props}
    />
  </RadixDropdownMenu.Portal>
));
DropdownMenuContent.displayName = "DropdownMenuContent";

export interface DropdownMenuItemProps
  extends React.ComponentPropsWithoutRef<typeof RadixDropdownMenu.Item> {
  danger?: boolean;
}

export const DropdownMenuItem = React.forwardRef<
  React.ComponentRef<typeof RadixDropdownMenu.Item>,
  DropdownMenuItemProps
>(({ className, danger = false, ...props }, ref) => (
  <RadixDropdownMenu.Item
    ref={ref}
    className={cn(
      "relative flex min-w-0 cursor-pointer select-none items-center gap-2 rounded-[var(--radius-sm)] px-2.5 py-1.5 text-[12px] outline-none transition-colors [&_svg]:h-3.5 [&_svg]:w-3.5 [&_svg]:shrink-0",
      "data-[disabled]:pointer-events-none data-[disabled]:opacity-45",
      danger
        ? "text-status-danger data-[highlighted]:bg-status-danger-bg"
        : "text-text-primary data-[highlighted]:bg-[var(--tint-hover)] [&_svg]:text-text-muted",
      className
    )}
    {...props}
  />
));
DropdownMenuItem.displayName = "DropdownMenuItem";

export const DropdownMenuSeparator = React.forwardRef<
  React.ComponentRef<typeof RadixDropdownMenu.Separator>,
  React.ComponentPropsWithoutRef<typeof RadixDropdownMenu.Separator>
>(({ className, ...props }, ref) => (
  <RadixDropdownMenu.Separator
    ref={ref}
    className={cn("h-2.5 shrink-0", className)}
    {...props}
  />
));
DropdownMenuSeparator.displayName = "DropdownMenuSeparator";

export const DropdownMenuLabel = React.forwardRef<
  React.ComponentRef<typeof RadixDropdownMenu.Label>,
  React.ComponentPropsWithoutRef<typeof RadixDropdownMenu.Label>
>(({ className, ...props }, ref) => (
  <RadixDropdownMenu.Label
    ref={ref}
    className={cn(
      "truncate px-2.5 py-1 text-[11px] font-semibold uppercase tracking-wider text-text-muted",
      className
    )}
    {...props}
  />
));
DropdownMenuLabel.displayName = "DropdownMenuLabel";
