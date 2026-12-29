import * as React from "react";
import type { ProfileRuntimeStatus, TargetOs } from "@/lib/api";
import {
  AVATAR_GLAZE_COLORS,
  GENERIC_ICON_MAP,
  parseAvatarIconToken,
  PLATFORM_ICON_MAP,
  resolveFluentEmojiUrl,
  type ProfileAvatarShape,
  type ProfileAvatarStyle,
} from "@/lib/avatarCatalog";
import { cn } from "@/lib/cn";
import { useUiStore } from "@/stores/uiStore";

export type ProfileAvatarSize = "sm" | "md" | "lg" | "xl";

export interface ProfileAvatarProps {
  name: string;
  color?: string | null;
  avatarIcon?: string | null;
  targetOs?: TargetOs | null;
  status: ProfileRuntimeStatus;
  size?: ProfileAvatarSize;
  /** Use the card wash as the ceramic avatar’s backdrop. */
  unframed?: boolean;
  /** Optional style override used by Settings live preview cards. */
  styleOverride?: ProfileAvatarStyle;
  /** Optional shape override used by Settings live preview cards. */
  shapeOverride?: ProfileAvatarShape;
  className?: string;
}

const SIZE_CLASSES: Record<ProfileAvatarSize, string> = {
  sm: "h-[24px] w-[24px]",
  md: "h-[30px] w-[30px]",
  lg: "h-[34px] w-[34px]",
  xl: "h-[44px] w-[44px]",
};

export const SQUIRCLE_RADIUS_CLASSES: Record<ProfileAvatarSize, string> = {
  sm: "rounded-[7px]",
  md: "rounded-[9px]",
  lg: "rounded-[10px]",
  xl: "rounded-[var(--radius-lg)]",
};

const MONOGRAM_FONT_CLASSES: Record<ProfileAvatarSize, string> = {
  sm: "text-[10px]",
  md: "text-[11px]",
  lg: "text-[12.5px]",
  xl: "text-[15.5px]",
};

const NATIVE_EMOJI_FONT_CLASSES: Record<ProfileAvatarSize, string> = {
  sm: "text-[14px]",
  md: "text-[16px]",
  lg: "text-[19px]",
  xl: "text-[24px]",
};

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function profileColor(name: string, color?: string | null): string {
  return color && /^#(?:[0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(color.trim())
    ? color.trim()
    : AVATAR_GLAZE_COLORS[hashString(name.toLowerCase()) % AVATAR_GLAZE_COLORS.length];
}

function normalizeHexRgb(hex: string): [number, number, number] {
  const clean = hex.trim().replace(/^#/, "");
  if (clean.length === 3 || clean.length === 4) {
    const r = Number.parseInt(clean[0] + clean[0], 16);
    const g = Number.parseInt(clean[1] + clean[1], 16);
    const b = Number.parseInt(clean[2] + clean[2], 16);
    if (!Number.isNaN(r) && !Number.isNaN(g) && !Number.isNaN(b)) {
      return [r, g, b];
    }
  }
  if (clean.length === 6 || clean.length === 8) {
    const r = Number.parseInt(clean.slice(0, 2), 16);
    const g = Number.parseInt(clean.slice(2, 4), 16);
    const b = Number.parseInt(clean.slice(4, 6), 16);
    if (!Number.isNaN(r) && !Number.isNaN(g) && !Number.isNaN(b)) {
      return [r, g, b];
    }
  }
  return [63, 142, 123];
}

function mixHex(c1: string, c2: string, t: number): string {
  const [r1, g1, b1] = normalizeHexRgb(c1);
  const [r2, g2, b2] = normalizeHexRgb(c2);
  const r = Math.round(r1 * (1 - t) + r2 * t);
  const g = Math.round(g1 * (1 - t) + g2 * t);
  const b = Math.round(b1 * (1 - t) + b2 * t);
  return `rgb(${r} ${g} ${b})`;
}

function extractInitials(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return "P";
  // Prefer first CJK character when starting with CJK ideographs/kana/hangul.
  const firstCode = trimmed.codePointAt(0) ?? 0;
  if (firstCode >= 0x2e80) {
    return Array.from(trimmed)[0] ?? "P";
  }
  const parts = trimmed.split(/[\s._\-/]+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0] ?? ""}${parts[1][0] ?? ""}`.toUpperCase();
  }
  return trimmed.slice(0, 2).toUpperCase();
}

function statusDotClass(status: ProfileRuntimeStatus): string {
  switch (status) {
    case "running":
      return "bg-status-ok";
    case "external_running":
      return "bg-status-warn";
    case "checking_proxy":
    case "starting":
    case "stopping":
      return "bg-status-warn animate-pulse";
    case "crashed":
      return "bg-status-danger";
    case "idle":
      return "border-[1.25px] border-status-idle bg-bg-canvas";
  }
}

function renderOsGlyph(targetOs: TargetOs | null | undefined): React.ReactNode {
  if (targetOs === "macos") {
    const apple = PLATFORM_ICON_MAP.get("apple");
    if (apple) {
      return (
        <svg
          viewBox="0 0 24 24"
          aria-hidden="true"
          className="h-[52%] w-[52%] shrink-0"
          fill="currentColor"
        >
          <path d={apple.path} />
        </svg>
      );
    }
  }
  if (targetOs === "linux") {
    return (
      <svg
        viewBox="0 0 16 16"
        aria-hidden="true"
        className="h-[52%] w-[52%] shrink-0"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <path d="M3 11.8 6.8 8 3 4.2M8.4 11.8h4.6" />
      </svg>
    );
  }
  // Default / Windows 4-pane window glyph
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-[48%] w-[48%] shrink-0"
      fill="currentColor"
    >
      <path d="M2 3.1 7.4 2.4v5.1H2V3.1zm6.3-.8L14 1.5v6H8.3V2.3zM2 8.5h5.4v5.1L2 12.9V8.5zm6.3 0H14v6l-5.7-.8V8.5z" />
    </svg>
  );
}

/**
 * Two-tier profile avatar renderer:
 * 1. Explicit manual `avatarIcon` (`platform:*`, `icon:*`, or `emoji:*` with offline
 *    Microsoft Fluent UI Emoji 3D PNGs and native Unicode fallback).
 * 2. Global default style from `uiStore` (`onigiri` 3-layer C6 ceramic mark by default,
 *    or `onigiri-solo`, `orb`, `monogram`, `os`).
 *
 * Container tints use `color-mix(in oklab, ...)` for smooth theme adaptation; SVG gradient
 * stops use deterministic sRGB `mixHex` so WebKitGTK and Chromium render identically.
 */
export const ProfileAvatar = React.memo(function ProfileAvatar({
  name,
  color,
  avatarIcon,
  targetOs,
  status,
  size = "md",
  unframed = false,
  styleOverride,
  shapeOverride,
  className,
}: ProfileAvatarProps) {
  const storedStyle = useUiStore((s) => s.profileAvatarStyle);
  const storedShape = useUiStore((s) => s.profileAvatarShape);
  const rawUid = React.useId();
  const uid = React.useMemo(() => `av-${rawUid.replace(/[^a-zA-Z0-9_-]/g, "")}`, [rawUid]);

  const effectiveStyle = styleOverride ?? storedStyle;
  const effectiveShape = shapeOverride ?? storedShape;
  const radiusClass =
    effectiveShape === "circle" ? "rounded-full" : SQUIRCLE_RADIUS_CLASSES[size];

  const baseColor = profileColor(name, color);

  const parsed = parseAvatarIconToken(avatarIcon);
  const showDot = status !== "idle";

  let boxStyle: React.CSSProperties;
  let content: React.ReactNode;
  let avatarKind: string = effectiveStyle;

  const platformDef =
    parsed?.kind === "platform" ? PLATFORM_ICON_MAP.get(parsed.slug) : undefined;
  const genericDef =
    parsed?.kind === "icon" ? GENERIC_ICON_MAP.get(parsed.slug) : undefined;

  if (platformDef) {
    avatarKind = "platform";
    if (platformDef.monochrome) {
      boxStyle = {
        backgroundColor: "color-mix(in oklab, var(--text-primary) 7%, var(--bg-surface))",
        boxShadow:
          "inset 0 0 0 1px color-mix(in oklab, var(--text-primary) 16%, transparent)",
        color: "var(--text-primary)",
      };
    } else {
      boxStyle = {
        backgroundColor: `color-mix(in oklab, ${platformDef.hex} 13%, var(--bg-surface))`,
        boxShadow: `inset 0 0 0 1px color-mix(in oklab, ${platformDef.hex} var(--avatar-platform-border-mix, 24%), transparent)`,
        color: `color-mix(in oklab, ${platformDef.hex} var(--avatar-platform-mix, 82%), var(--text-primary))`,
      };
    }
    content = (
      <svg
        viewBox="0 0 24 24"
        aria-hidden="true"
        className="h-[54%] w-[54%] shrink-0"
        fill="currentColor"
      >
        <path d={platformDef.path} />
      </svg>
    );
  } else if (genericDef) {
    avatarKind = "icon";
    const IconComp = genericDef.Icon;
    boxStyle = {
      backgroundColor: `color-mix(in oklab, ${baseColor} 14%, var(--bg-surface))`,
      boxShadow: `inset 0 0 0 1px color-mix(in oklab, ${baseColor} 25%, transparent)`,
      color: `color-mix(in oklab, ${baseColor} 76%, var(--text-primary))`,
    };
    content = (
      <IconComp
        aria-hidden="true"
        className="h-[54%] w-[54%] shrink-0"
        strokeWidth={1.9}
      />
    );
  } else if (parsed?.kind === "emoji") {
    const fluentUrl = resolveFluentEmojiUrl(parsed.glyph);
    boxStyle = {
      backgroundColor: `color-mix(in oklab, ${baseColor} 10%, var(--bg-surface))`,
      boxShadow: `inset 0 0 0 1px color-mix(in oklab, ${baseColor} 20%, var(--border-hairline))`,
    };
    if (fluentUrl) {
      avatarKind = "emoji-3d";
      content = (
        <img
          src={fluentUrl}
          alt=""
          aria-hidden="true"
          draggable={false}
          decoding="async"
          className="h-[72%] w-[72%] shrink-0 object-contain select-none"
        />
      );
    } else {
      avatarKind = "emoji-native";
      content = (
        <span className={cn("leading-none", NATIVE_EMOJI_FONT_CLASSES[size])}>
          {parsed.glyph}
        </span>
      );
    }
  } else if (effectiveStyle === "onigiri") {
    const shade = (amount: number) => mixHex(baseColor, "#1C110D", amount);
    const tint = (amount: number) => mixHex(baseColor, "#FFFCF7", amount);
    boxStyle = unframed ? {} : {
      backgroundColor: `color-mix(in oklab, ${baseColor} 10%, var(--bg-surface))`,
      boxShadow: `inset 0 0 0 1px color-mix(in oklab, ${baseColor} 21%, var(--border-hairline))`,
    };
    content = (
      <svg
        viewBox="0 0 64 64"
        aria-hidden="true"
        className={unframed ? "size-full" : "h-[78%] w-[78%] shrink-0"}
      >
        <defs>
          <linearGradient id={`${uid}-back`} x2="25%" y2="100%">
            <stop stopColor={tint(0.22)} />
            <stop offset=".18" stopColor={shade(0.08)} />
            <stop offset=".73" stopColor={shade(0.3)} />
            <stop offset="1" stopColor={shade(0.68)} />
          </linearGradient>
          <linearGradient id={`${uid}-band`} x2="40%" y2="100%">
            <stop stopColor={tint(0.58)} />
            <stop offset=".5" stopColor={tint(0.25)} />
            <stop offset=".87" stopColor={baseColor} />
            <stop offset="1" stopColor={shade(0.36)} />
          </linearGradient>
          <radialGradient id={`${uid}-face`} cx="42%" cy="36%" r="70%" fx="30%" fy="25%">
            <stop stopColor={tint(0.98)} />
            <stop offset=".58" stopColor={tint(0.8)} />
            <stop offset=".83" stopColor={mixHex("#E9E5DF", baseColor, 0.26)} />
            <stop offset=".95" stopColor={tint(0.71)} />
            <stop offset="1" stopColor={shade(0.06)} />
          </radialGradient>
          <linearGradient id={`${uid}-light`} x2="0" y2="100%">
            <stop stopColor="#FFF" stopOpacity=".44" />
            <stop offset=".65" stopColor="#FFF" stopOpacity=".95" />
            <stop offset="1" stopColor="#FFF" stopOpacity="0" />
          </linearGradient>
        </defs>
        <path
          d="M4 34C10 20 21 2 30 2Q36 1 44 9L56 22L29 62C8 57-4 52 4 34Z"
          fill={`url(#${uid}-back)`}
        />
        <path
          d="M13 42C18 27 31 6 40 7C46 7 56 20 59 29L38 61C20 65 8 57 13 42Z"
          fill={`url(#${uid}-band)`}
        />
        <path d="M13 42C19 25 32 5 41 7" stroke="#FFF" strokeOpacity=".46" fill="none" />
        <path
          d="M21 43C26 29 37 13 46 15C53 16 66 39 61 49C58 56 41 62 31 62C20 62 17 54 21 43Z"
          fill={`url(#${uid}-face)`}
          stroke={shade(0.15)}
          strokeOpacity=".23"
          strokeWidth=".8"
        />
        <path
          d="M21 51C27 42 49 22 54 24C50 20 46 19 40 23C31 30 24 41 21 51Z"
          fill={`url(#${uid}-light)`}
        />
        <path d="M22 48Q49 19 54 25" stroke="#FFF" strokeOpacity=".86" strokeWidth="1.4" fill="none" />
      </svg>
    );
  } else if (effectiveStyle === "onigiri-solo") {
    const band = mixHex(baseColor, "#1E293B", 0.18);
    const bodyTop = mixHex("#FFFFFF", baseColor, 0.08);
    const bodyBot = mixHex("#E6E8E4", baseColor, 0.26);
    const gradId = `${uid}-s`;
    const clipId = `${uid}-sc`;

    boxStyle = {
      backgroundColor: `color-mix(in oklab, ${baseColor} 12%, var(--bg-surface))`,
      boxShadow: `inset 0 0 0 1px color-mix(in oklab, ${baseColor} 24%, transparent)`,
    };
    content = (
      <svg
        viewBox="0 0 40 40"
        aria-hidden="true"
        className="h-[72%] w-[72%] shrink-0"
      >
        <defs>
          <linearGradient
            id={gradId}
            x1="10"
            y1="6"
            x2="32"
            y2="35"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor={bodyTop} />
            <stop offset="100%" stopColor={bodyBot} />
          </linearGradient>
          <clipPath id={clipId}>
            <path d="M20 4.5c4.2 0 9.4 7.6 12.6 14.8 2.8 6.4 2.4 10.6-.8 13-3.1 2.4-7.8 2.7-11.8 2.7s-8.7-.3-11.8-2.7c-3.2-2.4-3.6-6.6-.8-13C10.6 12.1 15.8 4.5 20 4.5z" />
          </clipPath>
        </defs>
        <path
          d="M20 4.5c4.2 0 9.4 7.6 12.6 14.8 2.8 6.4 2.4 10.6-.8 13-3.1 2.4-7.8 2.7-11.8 2.7s-8.7-.3-11.8-2.7c-3.2-2.4-3.6-6.6-.8-13C10.6 12.1 15.8 4.5 20 4.5z"
          fill={`url(#${gradId})`}
          stroke={band}
          strokeOpacity="0.34"
          strokeWidth="1.2"
        />
        <g clipPath={`url(#${clipId})`}>
          <path
            d="M4 31 33 13"
            stroke={band}
            strokeWidth="4.2"
            strokeLinecap="round"
          />
          <path
            d="M4 28.5 33 10.5"
            stroke="#FFFFFF"
            strokeOpacity="0.72"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </g>
      </svg>
    );
  } else if (effectiveStyle === "orb") {
    const hi = mixHex(baseColor, "#FFFFFF", 0.72);
    const mid = mixHex(baseColor, "#FFFFFF", 0.2);
    const deep = mixHex(baseColor, "#14202E", 0.34);

    boxStyle = {
      background: `radial-gradient(circle at 30% 26%, ${hi} 0%, ${mid} 42%, ${deep} 100%)`,
      boxShadow:
        "inset 0 1px 1px rgba(255,255,255,0.52), inset 0 -1px 2px rgba(0,0,0,0.16)",
    };
    content = (
      <span
        aria-hidden="true"
        className="block h-[20%] w-[36%] -translate-x-[18%] -translate-y-[65%] -rotate-[28deg] rounded-full bg-white/42"
      />
    );
  } else if (effectiveStyle === "os") {
    boxStyle = {
      background: `linear-gradient(155deg, color-mix(in oklab, ${baseColor} 13%, var(--bg-surface)), color-mix(in oklab, ${baseColor} 23%, var(--bg-surface)))`,
      boxShadow: `inset 0 0 0 1px color-mix(in oklab, ${baseColor} 25%, transparent)`,
      color: `color-mix(in oklab, ${baseColor} 72%, var(--text-primary))`,
    };
    content = renderOsGlyph(targetOs);
  } else {
    // Refined monogram
    const initials = extractInitials(name);
    boxStyle = {
      background: `linear-gradient(155deg, color-mix(in oklab, ${baseColor} 13%, var(--bg-surface)), color-mix(in oklab, ${baseColor} 23%, var(--bg-surface)))`,
      boxShadow: `inset 0 1px 0 rgba(255,255,255,0.28), inset 0 0 0 1px color-mix(in oklab, ${baseColor} 25%, transparent)`,
      color: `color-mix(in oklab, ${baseColor} 72%, var(--text-primary))`,
    };
    content = (
      <span
        className={cn(
          "font-semibold tracking-[-0.02em] tabular-nums",
          MONOGRAM_FONT_CLASSES[size]
        )}
      >
        {initials}
      </span>
    );
  }

  return (
    <span
      aria-hidden="true"
      data-avatar-kind={avatarKind}
      data-avatar-shape={effectiveShape}
      data-avatar-token={avatarIcon ?? undefined}
      className={cn(
        "relative inline-flex shrink-0 items-center justify-center select-none",
        SIZE_CLASSES[size],
        radiusClass,
        className
      )}
      style={boxStyle}
    >
      {content}
      <span
        data-status-dot={status}
        className={cn(
          "absolute -bottom-[1.5px] -right-[1.5px] h-[8.5px] w-[8.5px] rounded-full ring-[2px] ring-bg-canvas transition-colors",
          showDot ? statusDotClass(status) : "opacity-0"
        )}
      />
    </span>
  );
});
