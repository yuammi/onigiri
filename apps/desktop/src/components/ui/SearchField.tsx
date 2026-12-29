import * as React from "react";
import { Search, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/cn";
import { Input, type InputProps } from "./Input";

interface SearchFieldProps extends Omit<InputProps, "value" | "onChange" | "onKeyDown"> {
  value: string;
  onChange: (value: string) => void;
  inputRef?: React.RefObject<HTMLInputElement | null>;
}

/** Toolbar search with an optional trailing help action. */
export function SearchField({
  value,
  onChange,
  inputRef,
  className,
  children,
  ...input
}: SearchFieldProps) {
  const { t } = useTranslation();
  const localRef = React.useRef<HTMLInputElement>(null);
  const ref = inputRef ?? localRef;
  return (
    <div className={cn("relative", className)}>
      <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-text-muted" />
      <Input
        {...input}
        ref={ref}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={(event) => {
          if (event.key !== "Escape") return;
          if (event.nativeEvent.isComposing || event.keyCode === 229) {
            event.stopPropagation();
            return;
          }
          if (value) {
            event.stopPropagation();
            onChange("");
          }
        }}
        className={cn(
          "rounded-full border-border-hairline bg-bg-surface pl-9 text-[12px] shadow-[0_1px_2px_rgba(0,0,0,0.03)]",
          "h-(--control-toolbar)",
          children && value ? "pr-[58px]" : "pr-10"
        )}
      />
      {value && (
        <button
          type="button"
          aria-label={t("common.clear")}
          onClick={() => {
            onChange("");
            ref.current?.focus();
          }}
          className={cn(
            "absolute top-1/2 inline-flex size-[24px] -translate-y-1/2 items-center justify-center rounded-full",
            "text-text-muted transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary",
            children ? "right-[32px]" : "right-1.5"
          )}
        >
          <X className="size-3" />
        </button>
      )}
      {children}
    </div>
  );
}
