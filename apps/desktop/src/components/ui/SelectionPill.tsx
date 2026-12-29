import { useId } from "react";
import { m } from "motion/react";
import { MOTION_SPRING, useMotionAllowed } from "@/lib/motion";

const surfaces = {
  nav: "cfm-pill-lifted",
  group: "bg-[var(--tint-hover)]",
  control: "-z-10 cfm-pill-lifted",
  sidebar: "-z-10 bg-[var(--tint-active)]",
  swatch: "inset-ring-1 inset-ring-text-primary",
  glaze: "ring-[1.5px] ring-text-primary ring-offset-1 ring-offset-bg-surface",
};

// Motion measures in viewport pixels. In the CSS zoom fallback, transforms
// run in local units and the browser would scale the travel a second time.
// Native WebView zoom leaves --cfm-css-zoom at 1.
function localTravel(_: unknown, transform: string) {
  return transform.replace(/-?[\d.]+(?:e[+-]?\d+)?px/g, "calc($& / var(--cfm-css-zoom, 1))");
}

// Render once inside the selected, positioned item. Control and sidebar
// items isolate the highlight underneath their text. Nav labels use z-10.
export function useSelectionPill(
  surface: keyof typeof surfaces = "control",
  testId?: string
) {
  const id = useId();
  const motion = useMotionAllowed();
  return (
    <m.span
      aria-hidden="true"
      data-selection-pill=""
      data-testid={testId}
      layoutId={motion ? id : undefined}
      transformTemplate={localTravel}
      initial={false}
      transition={motion ? MOTION_SPRING.capsule : { duration: 0 }}
      className={`pointer-events-none absolute inset-0 ${surfaces[surface]}`}
      style={{ borderRadius: "inherit" }}
    />
  );
}
