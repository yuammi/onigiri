import * as React from "react";
import { Switch as RadixSwitch } from "radix-ui";
import { cn } from "@/lib/cn";

/**
 * Tactile spring-animated switch whose thumb stretches subtly toward its
 * travel direction while pressed, adapting cleanly across all theme presets.
 */
export const Switch = React.forwardRef<
  React.ComponentRef<typeof RadixSwitch.Root>,
  React.ComponentPropsWithoutRef<typeof RadixSwitch.Root>
>(
  (
    {
      className,
      onPointerDown,
      onPointerUp,
      onPointerLeave,
      onPointerCancel,
      ...props
    },
    ref
  ) => {
    const [pressed, setPressed] = React.useState(false);
    const release = () => setPressed(false);

    return (
      <RadixSwitch.Root
        ref={ref}
        data-pressed={pressed ? "true" : undefined}
        onPointerDown={(e) => {
          if (e.button === 0 && !props.disabled) {
            setPressed(true);
          }
          onPointerDown?.(e);
        }}
        onPointerUp={(e) => {
          release();
          onPointerUp?.(e);
        }}
        onPointerLeave={(e) => {
          release();
          onPointerLeave?.(e);
        }}
        onPointerCancel={(e) => {
          release();
          onPointerCancel?.(e);
        }}
        className={cn(
          "peer inline-flex h-[20px] w-[36px] shrink-0 cursor-pointer items-center rounded-full p-[2px] transition-colors duration-200 ease-out",
          "bg-[var(--tint-active)] data-[state=checked]:bg-cta-primary-bg",
          "disabled:cursor-not-allowed disabled:opacity-45",
          className
        )}
        {...props}
      >
        <RadixSwitch.Thumb
          className={cn(
            "cfm-switch-thumb pointer-events-none block h-[16px] shrink-0 rounded-full shadow-[0_1px_2.5px_rgba(0,0,0,0.22)]",
            "bg-bg-canvas data-[state=checked]:bg-cta-primary-text"
          )}
        />
      </RadixSwitch.Root>
    );
  }
);
Switch.displayName = "Switch";
