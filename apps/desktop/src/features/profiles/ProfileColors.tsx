import { Check, Pipette } from "lucide-react";
import { useTranslation } from "react-i18next";
import { AVATAR_GLAZE_COLORS } from "@/lib/avatarCatalog";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import { cn } from "@/lib/cn";

const THEME_COLORS = [
  "#3264AE", "#157B86", "#297557", "#9C6323", "#B3512A", "#AC3F66", "#7355A7", "#475569",
];

interface ProfileColorsProps {
  accent: string | null;
  onAccent: (color: string | null) => void;
  theme: string | null;
  onTheme: (color: string | null) => void;
}

export function ProfileColors({ accent, onAccent, theme, onTheme }: ProfileColorsProps) {
  const { t } = useTranslation();
  const custom = theme !== null && !THEME_COLORS.includes(theme);
  const pickerLabel = t("profileDrawer.fields.customTheme");
  const accentRing = useSelectionPill("swatch");
  const themeRing = useSelectionPill("swatch");
  return (
    <div className="space-y-4">
      {(["accent", "theme"] as const).map((kind) => {
        const browser = kind === "theme";
        const value = browser ? theme : accent;
        const update = browser ? onTheme : onAccent;
        const label = browser ? t("profileDrawer.fields.browserTheme") : t("profileDrawer.fields.color");
        return (
          <div key={kind} role="group" aria-label={label} className="space-y-1.5">
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
              <span className="text-[12px] font-medium text-text-primary">{label}</span>
              {browser && (
                <span className="text-[11px] leading-[1.6] text-text-muted">
                  {t("profileDrawer.fields.themeHint")}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => update(null)}
                aria-pressed={value === null}
                className={cn(
                  "mr-1 inline-flex h-(--control-md) min-w-[48px] items-center justify-center rounded-full px-2.5 text-[11.5px] transition-colors",
                  value === null
                    ? "cfm-pill-lifted font-medium text-text-primary"
                    : "bg-[var(--tint-input)] text-text-secondary hover:bg-[var(--tint-input-hover)]"
                )}
              >
                {browser ? t("profileDrawer.fields.themeDefault") : t("common.none")}
              </button>
              {(browser ? THEME_COLORS : AVATAR_GLAZE_COLORS).map((hex) => {
                const selected = value?.toUpperCase() === hex;
                return (
                  <button
                    key={hex}
                    type="button"
                    aria-label={hex}
                    title={hex}
                    aria-pressed={selected}
                    onClick={() => update(hex)}
                    className="cfm-press relative inline-flex size-(--control-md) items-center justify-center rounded-full hover:bg-[var(--tint-hover)]"
                  >
                    {selected && (browser ? themeRing : accentRing)}
                    <span
                      className="flex size-[24px] items-center justify-center rounded-full"
                      style={{ backgroundColor: hex }}
                    >
                      {selected && <Check className="size-3.5 text-white" strokeWidth={3} />}
                    </span>
                  </button>
                );
              })}
              {browser && (
                <label
                  title={pickerLabel}
                  className={cn(
                    "relative ml-1 inline-flex h-(--control-md) min-w-[90px] items-center justify-center gap-1.5 rounded-full px-2.5 text-[11.5px]",
                    "has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-[var(--focus-outline)]",
                    custom ? "cfm-pill-lifted text-text-primary" : "bg-[var(--tint-input)] text-text-secondary hover:bg-[var(--tint-input-hover)]"
                  )}
                >
                  <span
                    aria-hidden="true"
                    className="size-3.5 rounded-full shadow-[inset_0_0_0_1px_rgba(0,0,0,0.12)]"
                    style={{ background: custom ? theme : "conic-gradient(#e55d73,#f8be64,#57be8f,#4398da,#9568d6,#e55d73)" }}
                  />
                  {custom ? <span className="font-mono">{theme}</span> : (
                    <>{t("profileDrawer.fields.custom")}<Pipette className="size-3" /></>
                  )}
                  <input
                    type="color"
                    data-testid="profile-browser-theme-picker"
                    aria-label={pickerLabel}
                    value={theme ?? "#3264AE"}
                    onChange={(event) => onTheme(event.target.value.toUpperCase())}
                    className="absolute inset-0 size-full cursor-pointer opacity-0"
                  />
                </label>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
