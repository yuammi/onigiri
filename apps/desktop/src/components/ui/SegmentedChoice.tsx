import { useSelectionPill } from "./SelectionPill";
import { useId } from "react";
import { cn } from "@/lib/cn";

interface SegmentedChoiceProps<T extends string> {
  label: string;
  options: readonly { id: T; label: string }[];
  value: T;
  onChange: (value: T) => void;
  disabled?: boolean;
  testIdPrefix?: string;
}

export function SegmentedChoice<T extends string>({
  label,
  options,
  value,
  onChange,
  disabled,
  testIdPrefix,
}: SegmentedChoiceProps<T>) {
  const pill = useSelectionPill();
  const name = useId();
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className="grid auto-cols-fr grid-flow-col cfm-segments"
    >
      {options.map((option) => (
        <label
          key={option.id}
          className={cn(
            "relative isolate flex min-w-0 items-center justify-center rounded-full px-2 py-1 text-center text-[12px] leading-snug [overflow-wrap:anywhere] font-medium transition-colors",
            "has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-[var(--focus-outline)]",
            value === option.id
              ? "text-text-primary"
              : "text-text-secondary hover:text-text-primary",
            disabled && "opacity-50"
          )}
        >
          {value === option.id && pill}
          <input
            type="radio"
            name={name}
            checked={value === option.id}
            tabIndex={value === option.id ? 0 : -1}
            disabled={disabled}
            data-testid={testIdPrefix && `${testIdPrefix}-${option.id}`}
            onChange={() => onChange(option.id)}
            className="absolute inset-0 size-full cursor-pointer opacity-0 disabled:cursor-not-allowed"
          />
          {option.label}
        </label>
      ))}
    </div>
  );
}
