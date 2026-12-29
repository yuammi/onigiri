import { WorkspaceBoundary } from "./WorkspaceBoundary";
import * as React from "react";
import { Check, ChevronDown } from "lucide-react";
import { Select as RadixSelect } from "radix-ui";
import { fieldStyles } from "./fieldStyles";
import { cn } from "@/lib/cn";

export const Select = RadixSelect.Root;
export const SelectGroup = RadixSelect.Group;
export const SelectValue = RadixSelect.Value;

export interface SelectTriggerProps
  extends React.ComponentPropsWithoutRef<typeof RadixSelect.Trigger> {
  soft?: boolean;
}

export const SelectTrigger = React.forwardRef<
  React.ComponentRef<typeof RadixSelect.Trigger>,
  SelectTriggerProps
>(({ className, children, soft = true, ...props }, ref) => (
  <RadixSelect.Trigger
    ref={ref}
    className={cn(
      fieldStyles({ soft }),
      "inline-flex items-center justify-between gap-2",
      "data-[placeholder]:text-text-muted [&>span]:truncate",
      className
    )}
    {...props}
  >
    {children}
    <RadixSelect.Icon asChild>
      <ChevronDown className="h-3.5 w-3.5 shrink-0 text-text-muted" />
    </RadixSelect.Icon>
  </RadixSelect.Trigger>
));
SelectTrigger.displayName = "SelectTrigger";

export const SelectContent = React.forwardRef<
  React.ComponentRef<typeof RadixSelect.Content>,
  React.ComponentPropsWithoutRef<typeof RadixSelect.Content>
>(({ className, children, position = "popper", sideOffset = 4, ...props }, ref) => (
  <RadixSelect.Portal>
    <RadixSelect.Content
      ref={ref}
      collisionBoundary={React.useContext(WorkspaceBoundary)}
      collisionPadding={10}
      position={position}
      sideOffset={sideOffset}
      className={cn(
        "cfm-popover cfm-material-popover origin-[var(--radix-select-content-transform-origin)] relative z-50 max-h-72 min-w-[8rem] overflow-hidden rounded-[var(--radius-popover)] border border-border-hairline text-text-primary shadow-popover",
        position === "popper" && "cfm-select-menu w-[calc(var(--radix-select-trigger-width)/var(--cfm-css-zoom,1))]",
        className
      )}
      {...props}
    >
      <RadixSelect.Viewport className="p-1">{children}</RadixSelect.Viewport>
    </RadixSelect.Content>
  </RadixSelect.Portal>
));
SelectContent.displayName = "SelectContent";

export const SelectLabel = React.forwardRef<
  React.ComponentRef<typeof RadixSelect.Label>,
  React.ComponentPropsWithoutRef<typeof RadixSelect.Label>
>(({ className, ...props }, ref) => (
  <RadixSelect.Label
    ref={ref}
    className={cn(
      "px-2.5 py-1 text-[11px] font-semibold uppercase tracking-wider text-text-muted",
      className
    )}
    {...props}
  />
));
SelectLabel.displayName = "SelectLabel";

export const SelectItem = React.forwardRef<
  React.ComponentRef<typeof RadixSelect.Item>,
  React.ComponentPropsWithoutRef<typeof RadixSelect.Item>
>(({ className, children, ...props }, ref) => (
  <RadixSelect.Item
    ref={ref}
    className={cn(
      "relative flex w-full cursor-pointer select-none items-center rounded-[var(--radius-sm)] py-2 pl-7 pr-3 text-[12.5px] text-text-primary outline-none",
      "data-[highlighted]:bg-bg-surface-hover data-[disabled]:pointer-events-none data-[disabled]:opacity-45",
      className
    )}
    {...props}
  >
    <span className="absolute left-2 flex h-3.5 w-3.5 items-center justify-center">
      <RadixSelect.ItemIndicator>
        <Check className="h-3.5 w-3.5 text-text-primary" />
      </RadixSelect.ItemIndicator>
    </span>
    <RadixSelect.ItemText>{children}</RadixSelect.ItemText>
  </RadixSelect.Item>
));
SelectItem.displayName = "SelectItem";

export const SelectSeparator = React.forwardRef<
  React.ComponentRef<typeof RadixSelect.Separator>,
  React.ComponentPropsWithoutRef<typeof RadixSelect.Separator>
>(({ className, ...props }, ref) => (
  <RadixSelect.Separator
    ref={ref}
    className={cn("h-2.5 shrink-0", className)}
    {...props}
  />
));
SelectSeparator.displayName = "SelectSeparator";
