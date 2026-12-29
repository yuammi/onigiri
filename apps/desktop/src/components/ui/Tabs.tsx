import * as React from "react";
import { Tabs as RadixTabs } from "radix-ui";
import { cn } from "@/lib/cn";
import { useSelectionPill } from "./SelectionPill";

const ActiveTab = React.createContext<{ value?: string; pill: React.ReactNode }>({ pill: null });

export const Tabs = React.forwardRef<
  React.ComponentRef<typeof RadixTabs.Root>,
  React.ComponentPropsWithoutRef<typeof RadixTabs.Root>
>(({ value, defaultValue, onValueChange, ...props }, ref) => {
  const [local, setLocal] = React.useState(defaultValue);
  const current = value ?? local;
  const pill = useSelectionPill(props.orientation === "vertical" ? "sidebar" : "control");
  return (
    <ActiveTab.Provider value={{ value: current, pill }}>
      <RadixTabs.Root
        {...props}
        ref={ref}
        value={current}
        onValueChange={(next) => {
          if (value === undefined) setLocal(next);
          onValueChange?.(next);
        }}
      />
    </ActiveTab.Provider>
  );
});
Tabs.displayName = "Tabs";

export const TabsList = React.forwardRef<
  React.ComponentRef<typeof RadixTabs.List>,
  React.ComponentPropsWithoutRef<typeof RadixTabs.List> & { plain?: boolean }
>(({ className, plain = false, ...props }, ref) => (
  <RadixTabs.List
    ref={ref}
    className={cn(
      "inline-flex w-fit items-center",
      !plain && "cfm-segments",
      className
    )}
    {...props}
  />
));
TabsList.displayName = "TabsList";

export const TabsTrigger = React.forwardRef<
  React.ComponentRef<typeof RadixTabs.Trigger>,
  React.ComponentPropsWithoutRef<typeof RadixTabs.Trigger>
>(({ className, children, ...props }, ref) => {
  const { value, pill } = React.useContext(ActiveTab);
  return (
    <RadixTabs.Trigger
      ref={ref}
      className={cn(
        "relative isolate inline-flex items-center justify-center rounded-full px-3 py-1.5",
        "text-[12px] font-medium text-text-secondary transition-colors",
        "hover:text-text-primary data-[state=active]:text-text-primary",
        "disabled:pointer-events-none disabled:opacity-50",
        className
      )}
      {...props}
    >
      {value === props.value && pill}
      {children}
    </RadixTabs.Trigger>
  );
});
TabsTrigger.displayName = "TabsTrigger";

export const TabsContent = React.forwardRef<
  React.ComponentRef<typeof RadixTabs.Content>,
  React.ComponentPropsWithoutRef<typeof RadixTabs.Content>
>(({ className, ...props }, ref) => (
  <RadixTabs.Content
    ref={ref}
    className={cn("outline-none", className)}
    {...props}
  />
));
TabsContent.displayName = "TabsContent";
