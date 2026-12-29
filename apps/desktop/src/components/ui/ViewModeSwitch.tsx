import { LayoutGrid, List } from "lucide-react";
import { cn } from "@/lib/cn";
import { useSelectionPill } from "./SelectionPill";
import { SimpleTooltip } from "./Tooltip";

interface ViewModeSwitchProps<T extends "list" | "table"> {
  label: string;
  gridLabel: string;
  listLabel: string;
  listValue: T;
  value: "grid" | T;
  onChange: (value: "grid" | T) => void;
  testIdPrefix: string;
}

/** Keep the persisted list/table keys and accessible labels specific to each view. */
export function ViewModeSwitch<T extends "list" | "table">({
  label, gridLabel, listLabel, listValue, value, onChange, testIdPrefix,
}: ViewModeSwitchProps<T>) {
  const pill = useSelectionPill("nav");
  const options = [
    { mode: "grid", name: gridLabel, Icon: LayoutGrid },
    { mode: listValue, name: listLabel, Icon: List },
  ] as const;
  return (
    <div role="group" aria-label={label} className="cfm-segments inline-flex items-center">
      {options.map(({ mode, name, Icon }) => (
        <SimpleTooltip key={mode} content={name} side="bottom">
          <button
            type="button"
            data-testid={`${testIdPrefix}-${mode}`}
            aria-label={name}
            aria-pressed={value === mode}
            onClick={() => onChange(mode)}
            className={cn(
              "relative inline-flex w-(--control-md) items-center justify-center rounded-full transition-colors",
              value === mode ? "text-text-primary" : "text-text-muted hover:text-text-primary"
            )}
          >
            {value === mode && pill}
            <Icon aria-hidden="true" className="relative z-10 size-3.5" />
          </button>
        </SimpleTooltip>
      ))}
    </div>
  );
}
