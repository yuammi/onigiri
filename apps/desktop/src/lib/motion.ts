import { useReducedMotion } from "motion/react";

/**
 * Shared physics and timing tokens for Onigiri's Studio UI.
 * All motion honors OS reduced-motion preferences via `MotionConfig` and `useMotionAllowed`.
 */
export const MOTION_EASE_OUT: [number, number, number, number] = [0.22, 1, 0.36, 1];
export const MOTION_EASE_IN: [number, number, number, number] = [0.5, 0, 0.75, 0];

export const MOTION_DURATION = {
  fast: 0.12,
  base: 0.18,
  slow: 0.28,
} as const;

export const MOTION_SPRING = {
  /** Crisp horizontal pill slide inside the Studio top capsule & group tabs. */
  capsule: { type: "spring" as const, stiffness: 520, damping: 36, mass: 0.65 },
  /** Snappy button, badge, and icon settle. */
  snappy: { type: "spring" as const, stiffness: 580, damping: 34, mass: 0.55 },
  /** Gentle position reflow for cards, rows, and disclosure items. */
  position: { type: "spring" as const, stiffness: 460, damping: 34, mass: 0.6 },
  /** Floating bottom action dock & DraftSaveBar rise. */
  dock: { type: "spring" as const, stiffness: 440, damping: 32, mass: 0.7 },
} as const;

export const NAV_ORDER = [
  "profiles",
  "proxies",
  "extensions",
  "trash",
  "settings",
] as const;

/** Returns +1 when moving forward (left -> right) and -1 when moving backward. */
export function tabDirection(
  order: readonly string[],
  from: string | undefined,
  to: string | undefined
): 1 | -1 {
  const fromIdx = from === undefined ? -1 : order.indexOf(from);
  const toIdx = to === undefined ? -1 : order.indexOf(to);
  if (fromIdx < 0 || toIdx < 0) return 1;
  return toIdx < fromIdx ? -1 : 1;
}

/** False when the OS requests reduced motion (disables spring travel). */
export function useMotionAllowed(): boolean {
  return !useReducedMotion();
}
