import { WorkspaceBoundary } from "./WorkspaceBoundary";
import * as React from "react";
import { Check, ChevronRight } from "lucide-react";
import { ContextMenu as RadixContextMenu } from "radix-ui";
import { cn } from "@/lib/cn";

export const ContextMenu = RadixContextMenu.Root;
export const ContextMenuTrigger = RadixContextMenu.Trigger;
export const ContextMenuGroup = RadixContextMenu.Group;
export const ContextMenuPortal = RadixContextMenu.Portal;
export const ContextMenuSub = RadixContextMenu.Sub;
export const ContextMenuRadioGroup = RadixContextMenu.RadioGroup;

// A menu can shift under the pointer near the work area edge. Radix
// otherwise converts the opening right-button release into an item click.
function preventOpeningRelease(event: React.PointerEvent) {
  if (event.button === 2) event.preventDefault();
}

export const ContextMenuContent = React.forwardRef<
  React.ComponentRef<typeof RadixContextMenu.Content>,
  React.ComponentPropsWithoutRef<typeof RadixContextMenu.Content>
>(({ className, collisionPadding = 10, ...props }, ref) => (
  <RadixContextMenu.Portal>
    <RadixContextMenu.Content
      ref={ref}
      collisionBoundary={React.useContext(WorkspaceBoundary)}
      collisionPadding={collisionPadding}
      sticky="always"
      onPointerUpCapture={preventOpeningRelease}
      className={cn(
        "cfm-popover cfm-context-menu cfm-material-popover z-[70] overflow-y-auto overflow-x-hidden rounded-[var(--radius-popover)] p-1 text-text-primary shadow-popover",
        className
      )}
      {...props}
    />
  </RadixContextMenu.Portal>
));
ContextMenuContent.displayName = "ContextMenuContent";

export const ContextMenuSubTrigger = React.forwardRef<
  React.ComponentRef<typeof RadixContextMenu.SubTrigger>,
  React.ComponentPropsWithoutRef<typeof RadixContextMenu.SubTrigger> & {
    inset?: boolean;
  }
>(({ className, inset, children, ...props }, ref) => (
  <RadixContextMenu.SubTrigger
    ref={ref}
    className={cn(
      "flex cursor-pointer select-none items-center gap-2 rounded-[var(--radius-sm)] px-2.5 py-1.5 text-[12px] leading-4 text-text-primary outline-none transition-colors duration-100 data-[highlighted]:bg-[var(--tint-hover)] data-[state=open]:bg-[var(--tint-hover)] data-[disabled]:pointer-events-none data-[disabled]:opacity-40 [&_svg]:h-3.5 [&_svg]:w-3.5 [&_svg]:shrink-0 [&_svg]:text-text-muted",
      inset && "pl-7",
      className
    )}
    {...props}
  >
    {children}
    <ChevronRight className="ml-auto h-3.5 w-3.5 text-text-muted" />
  </RadixContextMenu.SubTrigger>
));
ContextMenuSubTrigger.displayName = "ContextMenuSubTrigger";

export const ContextMenuSubContent = React.forwardRef<
  React.ComponentRef<typeof RadixContextMenu.SubContent>,
  React.ComponentPropsWithoutRef<typeof RadixContextMenu.SubContent>
>(({ className, collisionPadding = 10, ...props }, ref) => (
  <RadixContextMenu.Portal>
    <RadixContextMenu.SubContent
      ref={ref}
      collisionBoundary={React.useContext(WorkspaceBoundary)}
      collisionPadding={collisionPadding}
      sticky="always"
      onPointerUpCapture={preventOpeningRelease}
      className={cn(
        "cfm-popover cfm-context-menu cfm-material-popover z-[75] [--menu-width:172px] [--menu-max-width:240px] overflow-y-auto overflow-x-hidden rounded-[var(--radius-popover)] p-1 text-text-primary shadow-popover",
        className
      )}
      {...props}
    />
  </RadixContextMenu.Portal>
));
ContextMenuSubContent.displayName = "ContextMenuSubContent";

export interface ContextMenuItemProps
  extends React.ComponentPropsWithoutRef<typeof RadixContextMenu.Item> {
  danger?: boolean;
  inset?: boolean;
}

export const ContextMenuItem = React.forwardRef<
  React.ComponentRef<typeof RadixContextMenu.Item>,
  ContextMenuItemProps
>(({ className, danger = false, inset, ...props }, ref) => (
  <RadixContextMenu.Item
    ref={ref}
    className={cn(
      "relative flex cursor-pointer select-none items-center gap-2 rounded-[var(--radius-sm)] px-2.5 py-1.5 text-[12px] leading-4 outline-none transition-colors duration-100 data-[disabled]:pointer-events-none data-[disabled]:opacity-40 [&_svg]:h-3.5 [&_svg]:w-3.5 [&_svg]:shrink-0",
      danger
        ? "text-status-danger data-[highlighted]:bg-status-danger-bg"
        : "text-text-primary data-[highlighted]:bg-[var(--tint-hover)] [&_svg]:text-text-muted",
      inset && "pl-7",
      className
    )}
    {...props}
  />
));
ContextMenuItem.displayName = "ContextMenuItem";

export const ContextMenuCheckboxItem = React.forwardRef<
  React.ComponentRef<typeof RadixContextMenu.CheckboxItem>,
  React.ComponentPropsWithoutRef<typeof RadixContextMenu.CheckboxItem>
>(({ className, children, checked, ...props }, ref) => (
  <RadixContextMenu.CheckboxItem
    ref={ref}
    checked={checked}
    className={cn(
      "relative flex min-w-0 cursor-pointer select-none items-center gap-2 rounded-[var(--radius-sm)] py-1.5 pl-7 pr-2.5 text-[12px] leading-4 text-text-primary outline-none transition-colors duration-100 data-[highlighted]:bg-[var(--tint-hover)] data-[disabled]:pointer-events-none data-[disabled]:opacity-40",
      className
    )}
    {...props}
  >
    <span className="absolute left-2 flex h-3.5 w-3.5 items-center justify-center">
      <RadixContextMenu.ItemIndicator>
        <Check className="h-3.5 w-3.5 text-text-primary" />
      </RadixContextMenu.ItemIndicator>
    </span>
    {children}
  </RadixContextMenu.CheckboxItem>
));
ContextMenuCheckboxItem.displayName = "ContextMenuCheckboxItem";

export const ContextMenuLabel = React.forwardRef<
  React.ComponentRef<typeof RadixContextMenu.Label>,
  React.ComponentPropsWithoutRef<typeof RadixContextMenu.Label>
>(({ className, ...props }, ref) => (
  <RadixContextMenu.Label
    ref={ref}
    className={cn(
      "truncate px-2.5 py-1 text-[11px] font-medium text-text-muted",
      className
    )}
    {...props}
  />
));
ContextMenuLabel.displayName = "ContextMenuLabel";

export const ContextMenuSeparator = React.forwardRef<
  React.ComponentRef<typeof RadixContextMenu.Separator>,
  React.ComponentPropsWithoutRef<typeof RadixContextMenu.Separator>
>(({ className, ...props }, ref) => (
  <RadixContextMenu.Separator
    ref={ref}
    className={cn("h-2.5 shrink-0", className)}
    {...props}
  />
));
ContextMenuSeparator.displayName = "ContextMenuSeparator";

export function ContextMenuShortcut({
  className,
  ...props
}: React.HTMLAttributes<HTMLSpanElement>) {
  return (
    <span
      className={cn(
        "ml-auto pl-4 font-mono text-[10.5px] tracking-tight text-text-muted",
        className
      )}
      {...props}
    />
  );
}
