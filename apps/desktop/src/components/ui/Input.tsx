import * as React from "react";
import { fieldStyles } from "./fieldStyles";
import { cn } from "@/lib/cn";

export interface InputProps
  extends React.InputHTMLAttributes<HTMLInputElement> {
  error?: boolean;
  mono?: boolean;
  soft?: boolean;
}

export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, error = false, mono = false, soft = true, ...props }, ref) => {
    return (
      <input
        ref={ref}
        aria-invalid={error || undefined}
        className={cn(
          fieldStyles({ soft, error }),
          "flex text-ellipsis placeholder:text-ellipsis placeholder:text-text-muted",
          mono && "font-mono text-[12px] tabular-nums",
          className
        )}
        {...props}
      />
    );
  }
);
Input.displayName = "Input";
