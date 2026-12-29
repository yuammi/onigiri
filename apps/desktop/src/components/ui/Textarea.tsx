import * as React from "react";
import { fieldStyles } from "./fieldStyles";
import { cn } from "@/lib/cn";

export interface TextareaProps
  extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  error?: boolean;
  mono?: boolean;
  soft?: boolean;
}

export const Textarea = React.forwardRef<HTMLTextAreaElement, TextareaProps>(
  ({ className, error = false, mono = false, soft = true, ...props }, ref) => {
    return (
      <textarea
        ref={ref}
        aria-invalid={error || undefined}
        className={cn(
          fieldStyles({ soft, error, multiline: true }),
          "flex placeholder:text-text-muted",
          mono && "font-mono text-[12px] tabular-nums",
          className
        )}
        {...props}
      />
    );
  }
);
Textarea.displayName = "Textarea";
