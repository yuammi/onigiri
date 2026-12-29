import type { ComponentPropsWithoutRef, KeyboardEvent } from "react";
import { cn } from "@/lib/cn";

// Keep focus and activation in the same keydown. A short press can end before
// a deferred focus event, leaving a different card focused and selected.
function moveChoice(event: KeyboardEvent<HTMLDivElement>) {
  if (event.altKey || event.metaKey || event.ctrlKey) return;
  const choices = Array.from(
    event.currentTarget.querySelectorAll<HTMLButtonElement>(
      ':scope > button[role="radio"]:enabled'
    )
  );
  const index = choices.findIndex((choice) => choice === event.target);
  if (index < 0) return;

  let next: number;
  switch (event.key) {
    case "ArrowDown":
    case "ArrowRight":
      next = (index + 1) % choices.length;
      break;
    case "ArrowUp":
    case "ArrowLeft":
      next = (index + choices.length - 1) % choices.length;
      break;
    case "Home":
      next = 0;
      break;
    case "End":
      next = choices.length - 1;
      break;
    default:
      return;
  }
  event.preventDefault();
  choices[next].focus();
  if (choices[next].getAttribute("aria-checked") !== "true") choices[next].click();
}

export function ChoiceGroup(props: ComponentPropsWithoutRef<"div">) {
  return <div {...props} role="radiogroup" onKeyDown={moveChoice} />;
}

interface ChoiceCardProps extends ComponentPropsWithoutRef<"button"> {
  selected: boolean;
  /** Designated tab stop if this group has no current selection. */
  entry?: boolean;
  variant?: "card" | "segment";
}

export function ChoiceCard({
  selected, entry, className, variant = "card", ...props
}: ChoiceCardProps) {
  return (
    <button
      {...props}
      type="button"
      role="radio"
      aria-checked={selected}
      tabIndex={selected || entry ? 0 : -1}
      className={cn(
        variant === "card" && [
          "cfm-press flex min-w-0 flex-col gap-2.5 rounded-[var(--radius-lg)] bg-bg-canvas/65 p-2.5 text-left",
          "hover:bg-bg-canvas aria-checked:bg-bg-canvas",
          "aria-checked:shadow-[0_0_0_1.5px_var(--cta-primary-bg),0_2px_8px_-2px_rgba(0,0,0,0.08)]",
        ],
        className
      )}
    />
  );
}
