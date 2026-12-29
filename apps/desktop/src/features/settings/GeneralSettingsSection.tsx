import { ChoiceCard, ChoiceGroup } from "@/components/ui/ChoiceCard";
import * as React from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  Check,
  ExternalLink,
  FolderOpen,
  Monitor,
  Moon,
  RotateCcw,
  Sun,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import brandIconDarkUrl from "@/assets/brand-icon-dark.png";
import brandIconLightUrl from "@/assets/brand-icon.png";
import { Badge, Button, Input, ProfileAvatar, Switch } from "@/components/ui";
import { changeAppLanguage } from "@/i18n";
import {
  api,
  type AppBootstrap,
  type AppTheme,
  type BrowserWindowSizeMode,
  type GeneralSettings,
  type UpdateSettingsPatch,
  type VaultStatus,
} from "@/lib/api";
import {
  PROFILE_AVATAR_STYLE_IDS,
  type ProfileAvatarShape,
} from "@/lib/avatarCatalog";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { openExternalUrl, revealPathInFileManager } from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import {
  DEFAULT_DARK_PALETTE,
  DEFAULT_LIGHT_PALETTE,
  THEME_PRESETS,
  type ThemePaletteTokens,
  type ThemePresetId,
} from "@/lib/theme";
import {
  DEFAULT_UI_SCALE,
  formatUiScalePercent,
  UI_SCALE_MAX_PERCENT,
  UI_SCALE_MIN_PERCENT,
  UI_SCALE_PRESETS,
} from "@/lib/uiScale";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import { useUiStore } from "@/stores/uiStore";

export interface GeneralSettingsSectionProps {
  bootstrap: AppBootstrap;
  settings: GeneralSettings;
  vaultStatus: VaultStatus;
}

const LANGUAGE_VALUES = ["auto", "en-US", "zh-CN"] as const;
type LanguageOption = (typeof LANGUAGE_VALUES)[number];

const AVATAR_SHAPE_VALUES: readonly ProfileAvatarShape[] = ["squircle", "circle"];
const AVATAR_PREVIEW_SAMPLES = [
  { name: "Alpha 1", color: "#3F8E7B", os: "windows" as const },
  { name: "Beta 2", color: "#3B6291", os: "macos" as const },
  { name: "Nova 3", color: "#D47D52", os: "linux" as const },
] as const;

const WINDOW_MIN_WIDTH = 480;
const WINDOW_MAX_WIDTH = 7680;
const WINDOW_MIN_HEIGHT = 360;
const WINDOW_MAX_HEIGHT = 4320;
const QUARTER_MIN_WIDTH = 640;
const QUARTER_MIN_HEIGHT = 400;

function readLogicalScreenWorkArea(): { width: number; height: number } | null {
  if (typeof window === "undefined" || !window.screen) {
    return null;
  }
  const availW = Math.round(window.screen.availWidth);
  const availH = Math.round(window.screen.availHeight);
  if (
    !Number.isFinite(availW) ||
    !Number.isFinite(availH) ||
    availW <= 0 ||
    availH <= 0
  ) {
    return null;
  }
  return { width: availW, height: availH };
}

function estimateQuarterScreenSize(
  workArea: { width: number; height: number } | null
): { width: number; height: number } | null {
  if (!workArea) return null;
  const rawW = Math.round(workArea.width / 2);
  const rawH = Math.round(workArea.height / 2);
  const minW = Math.min(QUARTER_MIN_WIDTH, workArea.width);
  const minH = Math.min(QUARTER_MIN_HEIGHT, workArea.height);
  return {
    width: Math.max(1, Math.max(rawW, minW)),
    height: Math.max(1, Math.max(rawH, minH)),
  };
}

function parseStrictIntInRange(
  raw: string,
  min: number,
  max: number
): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    return null;
  }
  return parsed;
}

function WindowModePreview({
  mode,
  active,
}: {
  mode: BrowserWindowSizeMode;
  active: boolean;
}) {
  const activeFrameClass = active
    ? "bg-cta-primary-bg/18 border-cta-primary-bg/75"
    : "bg-[var(--tint-active)] border-text-muted/35";
  const activeBarClass = active ? "bg-cta-primary-bg/65" : "bg-text-muted/40";

  return (
    <div
      aria-hidden="true"
      className="relative aspect-[5/2] min-h-[66px] w-full overflow-hidden rounded-[var(--radius-sm)] border border-[var(--tint-divider)] bg-bg-surface-subtle p-1"
    >
      {mode === "quarter_screen" && (
        <div className="grid h-full w-full grid-cols-2 grid-rows-2 gap-[3px]">
          <div
            className={cn(
              "flex flex-col overflow-hidden rounded-[3px] border transition-colors",
              activeFrameClass
            )}
          >
            <span className={cn("h-[4px] w-full", activeBarClass)} />
          </div>
          <div className="rounded-[3px] border border-dashed border-[var(--tint-divider)]" />
          <div className="rounded-[3px] border border-dashed border-[var(--tint-divider)]" />
          <div className="rounded-[3px] border border-dashed border-[var(--tint-divider)]" />
        </div>
      )}
      {mode === "hardware_preset" && (
        <div
          className={cn(
            "flex h-full w-full flex-col overflow-hidden rounded-[3px] border transition-colors",
            activeFrameClass
          )}
        >
          <span className={cn("h-[5px] w-full", activeBarClass)} />
        </div>
      )}
      {mode === "custom" && (
        <div className="flex h-full w-full items-center justify-center">
          <div
            className={cn(
              "flex h-[74%] w-[68%] flex-col overflow-hidden rounded-[3px] border border-dashed transition-colors",
              activeFrameClass
            )}
          >
            <span className={cn("h-[4px] w-full", activeBarClass)} />
          </div>
        </div>
      )}
    </div>
  );
}

function normalizeLanguageOption(
  lang: string | null | undefined
): LanguageOption {
  if (lang === "en-US" || lang === "zh-CN" || lang === "auto") {
    return lang;
  }
  return "auto";
}

/** Show the actual canvas, navigation, card and action colors at desktop proportions. */
function PaletteMiniWindow({
  palette,
  className,
}: {
  palette: ThemePaletteTokens;
  className?: string;
}) {
  return (
    <div
      aria-hidden="true"
      data-palette-preview=""
      style={{ backgroundColor: palette.bgCanvas, borderColor: palette.borderHairline }}
      className={cn(
        "flex aspect-[5/2] min-h-[66px] w-full flex-col justify-between gap-2 overflow-hidden rounded-[var(--radius-sm)] border p-[5%]",
        className
      )}
    >
      <div className="flex items-center justify-between">
        <span className="size-2.5 rounded-full" style={{ backgroundColor: palette.accent }} />
        <div className="flex h-3 w-1/3 rounded-full p-[1.5px]" style={{ backgroundColor: palette.borderHairline }}>
          <span className="w-1/3 rounded-full" style={{ backgroundColor: palette.bgSurface }} />
        </div>
        <span className="h-1 w-2 rounded-full" style={{ backgroundColor: palette.textMuted }} />
      </div>
      <div className="flex items-center justify-between">
        <span className="h-1.5 w-1/3 rounded-full" style={{ backgroundColor: palette.textPrimary }} />
        <span className="h-3 w-1/6 rounded-full" style={{ backgroundColor: palette.ctaBg }} />
      </div>
      <div className="grid flex-1 grid-cols-2 gap-[5%]">
        {[palette.statusOk, palette.statusWarn].map((color, index) => (
          <div
            key={index}
            style={{ backgroundColor: palette.bgSurface, borderColor: palette.borderHairline }}
            className="flex items-center gap-1.5 rounded-[5px] border px-2"
          >
            <span className="size-2 rounded-full" style={{ backgroundColor: color }} />
            <span className="h-1 w-2/3 rounded-full opacity-50" style={{ backgroundColor: palette.textSecondary }} />
          </div>
        ))}
      </div>
    </div>
  );
}

function ThemePreviewThumbnail({ mode }: { mode: AppTheme }) {
  return (
    <div className="relative w-full">
      <PaletteMiniWindow palette={mode === "dark" ? DEFAULT_DARK_PALETTE : DEFAULT_LIGHT_PALETTE} />
      {mode === "system" && (
        <PaletteMiniWindow
          palette={DEFAULT_DARK_PALETTE}
          className="absolute inset-0 [clip-path:polygon(60%_0,100%_0,100%_100%,40%_100%)]"
        />
      )}
    </div>
  );
}

// Settings writes return a full snapshot. Serialize them while allowing each
// control to display its own pending value, independent of the other controls.
function useGeneralSettingsUpdate(onError?: (patch: UpdateSettingsPatch) => void) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  return useMutation({
    scope: { id: "general-settings" },
    mutationKey: queryKeys.generalSettingsWrite,
    mutationFn: (patch: UpdateSettingsPatch) => api.updateSettings(patch),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.settings, updated);
      queryClient.setQueryData<AppBootstrap | undefined>(
        queryKeys.bootstrap,
        (prev) => (prev ? { ...prev, settings: updated } : prev)
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
    },
    onError: (err, patch) => {
      onError?.(patch);
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });
}

function GeneralSwitchRow({
  field,
  value,
  label,
  description,
  testId,
}: {
  field: "remember_window_geometry" | "firefox_disable_extension_auto_updates";
  value: boolean;
  label: string;
  description: string;
  testId: string;
}) {
  const id = React.useId();
  const save = useGeneralSettingsUpdate();
  const checked = save.isPending ? save.variables[field] ?? value : value;

  return (
    <div
      data-testid={`${testId}-block`}
      className="flex items-center justify-between gap-3 px-4 py-3"
    >
      <div className="min-w-0 flex-1">
        <label
          htmlFor={id}
          className="block cursor-pointer text-[12.5px] font-medium leading-snug text-text-primary"
        >
          {label}
        </label>
        <p id={`${id}-desc`} className="mt-1 text-[11.5px] leading-[1.6] text-text-muted">
          {description}
        </p>
      </div>
      <Switch
        id={id}
        checked={checked}
        aria-busy={save.isPending}
        aria-describedby={`${id}-desc`}
        data-testid={`${testId}-switch`}
        onCheckedChange={(next) => save.mutate({ [field]: next })}
      />
    </div>
  );
}

export function GeneralSettingsSection({
  bootstrap,
  settings,
  vaultStatus,
}: GeneralSettingsSectionProps) {
  const { t } = useTranslation();

  const theme = useUiStore((s) => s.theme);
  const themePreset = useUiStore((s) => s.themePreset);
  const setTheme = useUiStore((s) => s.setTheme);
  const setThemePreset = useUiStore((s) => s.setThemePreset);
  const uiScale = useUiStore((s) => s.uiScale);
  const setUiScale = useUiStore((s) => s.setUiScale);
  const profileAvatarStyle = useUiStore((s) => s.profileAvatarStyle);
  const setProfileAvatarStyle = useUiStore((s) => s.setProfileAvatarStyle);
  const profileAvatarShape = useUiStore((s) => s.profileAvatarShape);
  const setProfileAvatarShape = useUiStore((s) => s.setProfileAvatarShape);
  const pushToast = useUiStore((s) => s.pushToast);
  const shapePill = useSelectionPill();
  const scalePill = useSelectionPill();
  const committedScalePct = Math.round(uiScale * 100);
  const [scaleDraftPct, setScaleDraftPct] = React.useState<number>(committedScalePct);
  const [scaleInputText, setScaleInputText] = React.useState<string>(
    String(committedScalePct)
  );
  const [isDraggingScale, setIsDraggingScale] = React.useState(false);
  const scaleDraftRef = React.useRef(committedScalePct);
  const isDraggingScaleRef = React.useRef(false);

  React.useEffect(() => {
    if (!isDraggingScaleRef.current) {
      scaleDraftRef.current = committedScalePct;
      setScaleDraftPct(committedScalePct);
      setScaleInputText(String(committedScalePct));
    }
  }, [committedScalePct]);

  const commitScalePct = React.useCallback(
    (rawPct: number) => {
      const clamped = Number.isFinite(rawPct)
        ? Math.min(
            UI_SCALE_MAX_PERCENT,
            Math.max(UI_SCALE_MIN_PERCENT, Math.round(rawPct))
          )
        : Math.round(DEFAULT_UI_SCALE * 100);
      scaleDraftRef.current = clamped;
      setScaleDraftPct(clamped);
      setScaleInputText(String(clamped));
      if (clamped / 100 !== uiScale) {
        setUiScale(clamped / 100);
      }
    },
    [setUiScale, uiScale]
  );

  const commitScaleInputText = React.useCallback(() => {
    const parsed = Number.parseFloat(scaleInputText.trim());
    if (!Number.isFinite(parsed)) {
      scaleDraftRef.current = committedScalePct;
      setScaleDraftPct(committedScalePct);
      setScaleInputText(String(committedScalePct));
      return;
    }
    commitScalePct(parsed);
  }, [commitScalePct, committedScalePct, scaleInputText]);

  const [selectedLanguage, setSelectedLanguage] =
    React.useState<LanguageOption>(() =>
      normalizeLanguageOption(settings.language)
    );
  const [windowMode, setWindowMode] = React.useState<BrowserWindowSizeMode>(
    () => settings.browser_window_mode
  );
  const [widthDraft, setWidthDraft] = React.useState<string>(() =>
    String(settings.browser_window_width)
  );
  const [heightDraft, setHeightDraft] = React.useState<string>(() =>
    String(settings.browser_window_height)
  );
  const [widthTouched, setWidthTouched] = React.useState(false);
  const [heightTouched, setHeightTouched] = React.useState(false);
  const [customSubmitted, setCustomSubmitted] = React.useState(false);
  const [liveErrorAnnouncement, setLiveErrorAnnouncement] = React.useState("");

  const windowHeadingId = React.useId();
  const windowRangeHintId = React.useId();
  const widthInputId = React.useId();
  const heightInputId = React.useId();
  const widthErrorId = React.useId();
  const heightErrorId = React.useId();
  const widthInputRef = React.useRef<HTMLInputElement | null>(null);
  const heightInputRef = React.useRef<HTMLInputElement | null>(null);
  const screenWorkArea = React.useMemo(() => readLogicalScreenWorkArea(), []);
  const quarterPreview = React.useMemo(
    () => estimateQuarterScreenSize(screenWorkArea),
    [screenWorkArea]
  );

  React.useEffect(() => {
    setSelectedLanguage(normalizeLanguageOption(settings.language));
  }, [settings.language]);

  React.useEffect(() => {
    setWindowMode(settings.browser_window_mode);
  }, [settings.browser_window_mode]);

  React.useEffect(() => {
    setWidthDraft(String(settings.browser_window_width));
    setHeightDraft(String(settings.browser_window_height));
    setWidthTouched(false);
    setHeightTouched(false);
    setCustomSubmitted(false);
    setLiveErrorAnnouncement("");
  }, [settings.browser_window_width, settings.browser_window_height]);

  const updateSettingsMutation = useGeneralSettingsUpdate((patch) => {
    if (patch.browser_window_mode) setWindowMode(settings.browser_window_mode);
  });

  const parsedWidth = parseStrictIntInRange(
    widthDraft,
    WINDOW_MIN_WIDTH,
    WINDOW_MAX_WIDTH
  );
  const parsedHeight = parseStrictIntInRange(
    heightDraft,
    WINDOW_MIN_HEIGHT,
    WINDOW_MAX_HEIGHT
  );
  const showWidthError = (widthTouched || customSubmitted) && parsedWidth === null;
  const showHeightError =
    (heightTouched || customSubmitted) && parsedHeight === null;
  const widthErrorText = t("settings.general.windowCustomWidthError", {
    min: WINDOW_MIN_WIDTH,
    max: WINDOW_MAX_WIDTH,
  });
  const heightErrorText = t("settings.general.windowCustomHeightError", {
    min: WINDOW_MIN_HEIGHT,
    max: WINDOW_MAX_HEIGHT,
  });
  const customExceedsHostScreen =
    screenWorkArea !== null &&
    parsedWidth !== null &&
    parsedHeight !== null &&
    (parsedWidth > screenWorkArea.width || parsedHeight > screenWorkArea.height);

  const handleWindowModeSelect = (nextMode: BrowserWindowSizeMode) => {
    setWindowMode(nextMode);
    if (nextMode !== settings.browser_window_mode) {
      updateSettingsMutation.mutate({ browser_window_mode: nextMode });
    }
  };

  const handleSaveCustomWindowSize = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setCustomSubmitted(true);
    setWidthTouched(true);
    setHeightTouched(true);

    if (parsedWidth === null) {
      setLiveErrorAnnouncement("");
      widthInputRef.current?.focus();
      return;
    }
    if (parsedHeight === null) {
      setLiveErrorAnnouncement("");
      heightInputRef.current?.focus();
      return;
    }

    setLiveErrorAnnouncement("");
    updateSettingsMutation.mutate(
      {
        browser_window_mode: "custom",
        browser_window_width: parsedWidth,
        browser_window_height: parsedHeight,
      },
      {
        onSuccess: (updated) => {
          setWidthDraft(String(updated.browser_window_width));
          setHeightDraft(String(updated.browser_window_height));
          pushToast({
            message: t("settings.general.windowCustomSavedToast", {
              width: updated.browser_window_width,
              height: updated.browser_window_height,
            }),
            tone: "success",
          });
        },
      }
    );
  };

  const handleLanguageChange = async (value: LanguageOption) => {
    setSelectedLanguage(value);
    await changeAppLanguage(value);
    updateSettingsMutation.mutate({ language: value });
  };

  const handleThemeSelect = (nextTheme: AppTheme) => {
    setTheme(nextTheme, { animate: true, resetPreset: true });
    updateSettingsMutation.mutate({ theme: nextTheme });
  };

  const handlePresetSelect = (
    presetId: Exclude<ThemePresetId, "default">,
    mode: "light" | "dark"
  ) => {
    setThemePreset(presetId, { animate: true });
    updateSettingsMutation.mutate({ theme: mode });
  };

  const themeOptions: Array<{
    value: AppTheme;
    label: string;
    icon: React.ReactNode;
  }> = [
    {
      value: "light",
      label: t("settings.general.themeLight"),
      icon: <Sun className="h-3.5 w-3.5 shrink-0" />,
    },
    {
      value: "dark",
      label: t("settings.general.themeDark"),
      icon: <Moon className="h-3.5 w-3.5 shrink-0" />,
    },
    {
      value: "system",
      label: t("settings.general.themeSystem"),
      icon: <Monitor className="h-3.5 w-3.5 shrink-0" />,
    },
  ];

  const languageCards: Array<{ value: LanguageOption; label: string }> = [
    { value: "auto", label: t("settings.general.languageAuto") },
    { value: "en-US", label: t("settings.general.languageEn") },
    { value: "zh-CN", label: t("settings.general.languageZh") },
  ];

  const isPortable = bootstrap.runtime_mode === "portable";

  return (
    <div className="@container/appearance">
      {/* Default Monochrome Light / Dark / System Mode Cards */}
      <div className="space-y-3 px-4 py-4">
        <div className="text-[12.5px] font-medium text-text-primary">
          {t("settings.general.theme")}
        </div>

        <ChoiceGroup
          aria-label={t("settings.general.theme")}
          data-testid="settings-theme-switcher"
          className="grid grid-cols-3 gap-3"
        >
          {themeOptions.map((option) => {
            const active = themePreset === "default" && theme === option.value;
            return (
              <ChoiceCard
                key={option.value}
                selected={active}
                entry={themePreset !== "default" && option.value === "light"}
                data-testid={`settings-theme-${option.value}`}
                onClick={() => handleThemeSelect(option.value)}
              >
                <ThemePreviewThumbnail mode={option.value} />
                <div className="flex items-center justify-between gap-1.5 px-1 py-0.5">
                  <span className="inline-flex min-w-0 items-center gap-1.5 text-[12px] font-medium text-text-primary">
                    {option.icon}
                    <span className="truncate">{option.label}</span>
                  </span>
                  {active && (
                    <Check className="h-3.5 w-3.5 shrink-0 text-text-primary" />
                  )}
                </div>
              </ChoiceCard>
            );
          })}
        </ChoiceGroup>
      </div>

      {/* Curated Offline Palette Presets Grid */}
      <div className="space-y-3 px-4 py-4">
        <div className="flex min-h-(--control-xs) items-center justify-between gap-2">
          <div className="text-[12.5px] font-medium text-text-primary">
            {t("settings.general.palettePresets")}
          </div>
          {themePreset !== "default" && (
            <Button
              variant="ghost"
              size="xs"
              data-testid="settings-preset-reset"
              onClick={() => setThemePreset("default", { animate: true })}
            >
              <RotateCcw className="h-3 w-3" />
              {t("settings.general.resetPreset")}
            </Button>
          )}
        </div>

        <ChoiceGroup
          aria-label={t("settings.general.palettePresets")}
          data-testid="settings-preset-switcher"
          className="grid grid-cols-2 gap-3 @[520px]/appearance:grid-cols-3 @[700px]/appearance:grid-cols-4"
        >
          {THEME_PRESETS.map((preset) => {
            const active = themePreset === preset.id;
            return (
              <ChoiceCard
                key={preset.id}
                selected={active}
                entry={themePreset === "default" && preset === THEME_PRESETS[0]}
                data-testid={`settings-preset-${preset.id}`}
                onClick={() => handlePresetSelect(preset.id, preset.mode)}
              >
                <PaletteMiniWindow palette={preset.palette} />
                <div className="flex items-center justify-between gap-1 px-0.5">
                  <span className="truncate text-[12px] font-medium text-text-primary">
                    {preset.name}
                  </span>
                  {active && (
                    <Check className="h-3 w-3 shrink-0 text-text-primary" />
                  )}
                </div>
              </ChoiceCard>
            );
          })}
        </ChoiceGroup>
      </div>

      {/* Default Profile Avatar Style & Shape */}
      <div
        data-testid="settings-avatar-block"
        className="space-y-3 px-4 py-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="text-[12.5px] font-medium text-text-primary">
            {t("settings.general.profileAvatar")}
          </div>

          <ChoiceGroup
            aria-label={t("settings.general.profileAvatarShape")}
            data-testid="settings-avatar-shape-switcher"
            className="cfm-segments relative inline-flex shrink-0 items-center"
          >
            {AVATAR_SHAPE_VALUES.map((shape) => {
              const active = profileAvatarShape === shape;
              return (
                <ChoiceCard
                  key={shape}
                  variant="segment"
                  selected={active}
                  data-testid={`settings-avatar-shape-${shape}`}
                  onClick={() => setProfileAvatarShape(shape)}
                  className={cn(
                    "relative isolate inline-flex h-(--control-sm) items-center justify-center rounded-full px-3 text-[11.5px] transition-colors",
                    active
                      ? "font-medium text-text-primary"
                      : "font-medium text-text-secondary hover:text-text-primary"
                  )}
                >
                  {active && shapePill}
                  {t(`avatar.shapes.${shape}`)}
                </ChoiceCard>
              );
            })}
          </ChoiceGroup>
        </div>

        <ChoiceGroup
          aria-label={t("settings.general.profileAvatar")}
          data-testid="settings-avatar-style-switcher"
          className="grid grid-cols-2 gap-3 @[510px]/appearance:grid-cols-3 @[800px]/appearance:grid-cols-5"
        >
          {PROFILE_AVATAR_STYLE_IDS.map((styleId) => {
            const active = profileAvatarStyle === styleId;
            return (
              <ChoiceCard
                key={styleId}
                aria-label={t(`avatar.styles.${styleId}`)}
                className="relative p-1.5"
                selected={active}
                data-testid={`settings-avatar-style-${styleId}`}
                onClick={() => setProfileAvatarStyle(styleId)}
              >
                <div className="flex min-h-[62px] items-center justify-center gap-2 rounded-[var(--radius-sm)] bg-bg-surface-subtle/80 px-1.5 py-2">
                  {AVATAR_PREVIEW_SAMPLES.map((sample) => (
                    <ProfileAvatar
                      key={sample.name}
                      name={sample.name}
                      color={sample.color}
                      targetOs={sample.os}
                      status="idle"
                      size="md"
                      styleOverride={styleId}
                      shapeOverride={profileAvatarShape}
                    />
                  ))}
                </div>
                {active && (
                  <Check
                    aria-hidden="true"
                    className="absolute right-2 top-2 size-4 rounded-full bg-cta-primary-bg p-0.5 text-cta-primary-text"
                  />
                )}
              </ChoiceCard>
            );
          })}
        </ChoiceGroup>
      </div>

      {/* Interface Scale (DPI) Continuous Slider + Input + Quick Presets */}
      <div className="space-y-3 px-4 py-3.5" data-testid="settings-scale-switcher">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="text-[12.5px] font-medium text-text-primary">
              {t("settings.general.uiScale")}
            </span>
            {isDraggingScale && scaleDraftPct !== committedScalePct && (
              <span className="rounded-full border border-border-hairline bg-bg-surface-subtle px-2 py-0.5 text-[10.5px] text-text-muted">
                {t("settings.general.uiScaleReleaseHint")}
              </span>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <div className="inline-flex h-7 items-center rounded-[var(--radius-sm)] border border-border-hairline bg-[var(--tint-input)] px-2 focus-within:border-border-strong focus-within:ring-1 focus-within:ring-border-strong">
              <input
                type="number"
                inputMode="numeric"
                min={UI_SCALE_MIN_PERCENT}
                max={UI_SCALE_MAX_PERCENT}
                step={1}
                aria-label={t("settings.general.uiScaleInputAria")}
                data-testid="settings-scale-input"
                value={scaleInputText}
                onChange={(e) => {
                  setScaleInputText(e.target.value);
                  const parsed = Number.parseFloat(e.target.value);
                  if (Number.isFinite(parsed)) {
                    const clamped = Math.min(
                      UI_SCALE_MAX_PERCENT,
                      Math.max(UI_SCALE_MIN_PERCENT, Math.round(parsed))
                    );
                    scaleDraftRef.current = clamped;
                    setScaleDraftPct(clamped);
                  }
                }}
                onBlur={commitScaleInputText}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    commitScaleInputText();
                  } else if (e.key === "Escape") {
                    e.stopPropagation();
                    scaleDraftRef.current = committedScalePct;
                    setScaleDraftPct(committedScalePct);
                    setScaleInputText(String(committedScalePct));
                  }
                }}
                className="w-[40px] bg-transparent text-right text-[12px] font-semibold tabular-nums text-text-primary outline-none [appearance:textfield] [&::-webkit-inner-spin-button]:appearance-none [&::-webkit-outer-spin-button]:appearance-none"
              />
              <span className="ml-0.5 select-none text-[11px] text-text-muted">%</span>
            </div>

            <button
              type="button"
              data-testid="settings-scale-reset"
              disabled={
                committedScalePct === Math.round(DEFAULT_UI_SCALE * 100) &&
                scaleDraftPct === Math.round(DEFAULT_UI_SCALE * 100)
              }
              onClick={() => commitScalePct(Math.round(DEFAULT_UI_SCALE * 100))}
              className="inline-flex h-7 items-center justify-center rounded-[var(--radius-sm)] border border-border-hairline bg-bg-surface px-2.5 text-[11.5px] font-medium text-text-secondary transition-colors hover:bg-bg-surface-hover hover:text-text-primary disabled:cursor-default disabled:opacity-45"
            >
              {t("settings.general.uiScaleReset")}
            </button>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <span className="w-[34px] shrink-0 text-[11px] tabular-nums text-text-muted">
            {UI_SCALE_MIN_PERCENT}%
          </span>
          <input
            type="range"
            min={UI_SCALE_MIN_PERCENT}
            max={UI_SCALE_MAX_PERCENT}
            step={1}
            aria-label={t("settings.general.uiScale")}
            aria-valuetext={`${scaleDraftPct}%`}
            data-testid="settings-scale-slider"
            value={scaleDraftPct}
            style={
              {
                "--range-pct": `${
                  ((scaleDraftPct - UI_SCALE_MIN_PERCENT) /
                    (UI_SCALE_MAX_PERCENT - UI_SCALE_MIN_PERCENT)) *
                  100
                }%`,
              } as React.CSSProperties
            }
            onPointerDown={() => {
              isDraggingScaleRef.current = true;
              setIsDraggingScale(true);
            }}
            onChange={(e) => {
              const nextPct = Number.parseInt(e.target.value, 10);
              if (!Number.isFinite(nextPct)) return;
              scaleDraftRef.current = nextPct;
              setScaleDraftPct(nextPct);
              setScaleInputText(String(nextPct));
            }}
            onPointerUp={() => {
              isDraggingScaleRef.current = false;
              setIsDraggingScale(false);
              commitScalePct(scaleDraftRef.current);
            }}
            onPointerCancel={() => {
              isDraggingScaleRef.current = false;
              setIsDraggingScale(false);
              commitScalePct(scaleDraftRef.current);
            }}
            onTouchEnd={() => {
              isDraggingScaleRef.current = false;
              setIsDraggingScale(false);
              commitScalePct(scaleDraftRef.current);
            }}
            onBlur={() => {
              if (isDraggingScaleRef.current || scaleDraftRef.current !== committedScalePct) {
                isDraggingScaleRef.current = false;
                setIsDraggingScale(false);
                commitScalePct(scaleDraftRef.current);
              }
            }}
            onKeyUp={(e) => {
              if (
                e.key === "ArrowLeft" ||
                e.key === "ArrowRight" ||
                e.key === "ArrowUp" ||
                e.key === "ArrowDown" ||
                e.key === "Home" ||
                e.key === "End" ||
                e.key === "PageUp" ||
                e.key === "PageDown"
              ) {
                commitScalePct(scaleDraftRef.current);
              }
            }}
            className="cfm-range min-w-0 flex-1"
          />
          <span className="w-[36px] shrink-0 text-right text-[11px] tabular-nums text-text-muted">
            {UI_SCALE_MAX_PERCENT}%
          </span>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex flex-wrap items-center gap-1">
            {UI_SCALE_PRESETS.map((preset) => {
              const pct = Math.round(preset * 100);
              const active = committedScalePct === pct && scaleDraftPct === pct;
              return (
                <button
                  key={preset}
                  type="button"
                  aria-pressed={active}
                  data-testid={`settings-scale-${pct}`}
                  onClick={() => commitScalePct(pct)}
                  className={cn(
                    "relative isolate inline-flex h-(--control-sm) min-w-[48px] items-center justify-center rounded-full border px-2.5 text-[11.5px] tabular-nums transition-colors",
                    active
                      ? "border-transparent font-medium text-text-primary"
                      : "border-transparent bg-[var(--tint-hover)] font-medium text-text-secondary hover:border-border-hairline hover:text-text-primary"
                  )}
                >
                  {active && scalePill}
                  {formatUiScalePercent(preset)}
                </button>
              );
            })}
          </div>

          {scaleDraftPct >= 160 && (
            <span className="text-[11px] text-text-muted">
              {t("settings.general.uiScaleHighWarn")}
            </span>
          )}
        </div>
      </div>

      {/* Card Grid Language Selector */}
      <div className="space-y-2.5 px-4 py-3.5">
        <div className="text-[12.5px] font-medium text-text-primary">
          {t("settings.general.language")}
        </div>

        <ChoiceGroup
          aria-label={t("settings.general.language")}
          data-testid="settings-language-select"
          className="grid max-w-[620px] grid-cols-3 gap-3"
        >
          {languageCards.map((card) => {
            const active = selectedLanguage === card.value;
            return (
              <ChoiceCard
                key={card.value}
                selected={active}
                data-testid={`settings-language-option-${card.value}`}
                onClick={() => {
                  void handleLanguageChange(card.value);
                }}
                className="flex-row items-center justify-between gap-1 px-2.5 py-2.5"
              >
                <span className="truncate text-[12.5px] font-medium text-text-primary">
                  {card.label}
                </span>
                {active && (
                  <Check className="h-3.5 w-3.5 shrink-0 text-text-primary" />
                )}
              </ChoiceCard>
            );
          })}
        </ChoiceGroup>
      </div>

      {/* Default Browser Launch Window Size & Remember Geometry */}
      <div
        data-testid="settings-browser-window-block"
        className="space-y-3 px-4 py-4"
      >
        <div>
          <div
            id={windowHeadingId}
            className="text-[12.5px] font-medium text-text-primary"
          >
            {t("settings.general.browserWindow")}
          </div>
          <p className="mt-1 text-[11.5px] leading-[1.6] text-text-muted">
            {t("settings.general.browserWindowDesc")}
          </p>
        </div>

        <ChoiceGroup
          aria-labelledby={windowHeadingId}
          data-testid="settings-window-mode-switcher"
          className="grid grid-cols-1 gap-3 @[510px]/appearance:grid-cols-3"
        >
          {(
            [
              {
                value: "quarter_screen",
                label: t("settings.general.windowModeQuarter"),
                subtitle: quarterPreview
                  ? t("settings.general.windowModeQuarterHint", {
                      width: quarterPreview.width,
                      height: quarterPreview.height,
                    })
                  : t("settings.general.windowModeQuarterDesc"),
                isDefault: true,
              },
              {
                value: "hardware_preset",
                label: t("settings.general.windowModePreset"),
                subtitle: t("settings.general.windowModePresetDesc"),
                isDefault: false,
              },
              {
                value: "custom",
                label: t("settings.general.windowModeCustom"),
                subtitle: t("settings.general.windowModeCustomHint", {
                  width: settings.browser_window_width,
                  height: settings.browser_window_height,
                }),
                isDefault: false,
              },
            ] as const
          ).map((card) => {
            const active = windowMode === card.value;
            return (
              <ChoiceCard
                key={card.value}
                selected={active}
                data-testid={`settings-window-mode-${card.value}`}
                onClick={() => handleWindowModeSelect(card.value)}
              >
                <WindowModePreview mode={card.value} active={active} />
                <div className="flex items-start justify-between gap-1.5 px-0.5">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5 text-[12px] font-medium leading-snug text-text-primary">
                      <span>{card.label}</span>
                      {card.isDefault && (
                        <Badge
                          variant="neutral"
                          className="h-4 px-1.5 text-[9.5px] font-medium"
                        >
                          {t("settings.general.windowDefaultBadge")}
                        </Badge>
                      )}
                    </div>
                    <div className="text-[10.5px] leading-snug tabular-nums text-text-muted">
                      {card.subtitle}
                    </div>
                  </div>
                  {active && (
                    <Check
                      aria-hidden="true"
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-text-primary"
                    />
                  )}
                </div>
              </ChoiceCard>
            );
          })}
        </ChoiceGroup>

        {windowMode === "custom" && (
          <form
            noValidate
            data-testid="settings-window-custom-form"
            onSubmit={handleSaveCustomWindowSize}
            className="space-y-3 rounded-[var(--radius-lg)] bg-bg-canvas/75 p-3.5"
          >
            {/* Single polite live region announcing field validation errors on blur */}
            <div aria-live="polite" className="sr-only">
              {liveErrorAnnouncement}
            </div>

            <p
              id={windowRangeHintId}
              className="text-[11px] leading-[1.6] tabular-nums text-text-muted"
            >
              {screenWorkArea
                ? t("settings.general.windowCustomRangeWithScreenHint", {
                    minW: WINDOW_MIN_WIDTH,
                    maxW: WINDOW_MAX_WIDTH,
                    minH: WINDOW_MIN_HEIGHT,
                    maxH: WINDOW_MAX_HEIGHT,
                    screenW: screenWorkArea.width,
                    screenH: screenWorkArea.height,
                  })
                : t("settings.general.windowCustomRangeHint", {
                    minW: WINDOW_MIN_WIDTH,
                    maxW: WINDOW_MAX_WIDTH,
                    minH: WINDOW_MIN_HEIGHT,
                    maxH: WINDOW_MAX_HEIGHT,
                  })}
            </p>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-start">
              <div className="min-w-0 space-y-1">
                <label
                  htmlFor={widthInputId}
                  className="block text-[11.5px] font-medium text-text-primary"
                >
                  {t("settings.general.windowCustomWidth")}
                </label>
                <Input
                  ref={widthInputRef}
                  id={widthInputId}
                  type="number"
                  inputMode="numeric"
                  min={WINDOW_MIN_WIDTH}
                  max={WINDOW_MAX_WIDTH}
                  step={1}
                  required
                  value={widthDraft}
                  aria-invalid={showWidthError ? "true" : "false"}
                  aria-describedby={
                    showWidthError
                      ? `${windowRangeHintId} ${widthErrorId}`
                      : windowRangeHintId
                  }
                  data-testid="settings-window-width-input"
                  onChange={(e) => {
                    const next = e.target.value;
                    setWidthDraft(next);
                    if (
                      parseStrictIntInRange(
                        next,
                        WINDOW_MIN_WIDTH,
                        WINDOW_MAX_WIDTH
                      ) !== null
                    ) {
                      setLiveErrorAnnouncement("");
                    }
                  }}
                  onBlur={() => {
                    setWidthTouched(true);
                    if (
                      parseStrictIntInRange(
                        widthDraft,
                        WINDOW_MIN_WIDTH,
                        WINDOW_MAX_WIDTH
                      ) === null
                    ) {
                      setLiveErrorAnnouncement(
                        `${t("settings.general.windowCustomWidth")}: ${widthErrorText}`
                      );
                    }
                  }}
                  className={cn(
                    "h-(--control-md) tabular-nums",
                    showWidthError &&
                      "border-status-danger-border bg-status-danger-bg/40 focus:border-status-danger-border"
                  )}
                />
                {showWidthError && (
                  <p
                    id={widthErrorId}
                    data-testid="settings-window-width-error"
                    className="flex items-start gap-1 text-[11px] leading-[1.6] text-status-danger"
                  >
                    <AlertCircle
                      aria-hidden="true"
                      className="mt-0.5 h-3 w-3 shrink-0"
                    />
                    <span>{widthErrorText}</span>
                  </p>
                )}
              </div>

              <div className="min-w-0 space-y-1">
                <label
                  htmlFor={heightInputId}
                  className="block text-[11.5px] font-medium text-text-primary"
                >
                  {t("settings.general.windowCustomHeight")}
                </label>
                <Input
                  ref={heightInputRef}
                  id={heightInputId}
                  type="number"
                  inputMode="numeric"
                  min={WINDOW_MIN_HEIGHT}
                  max={WINDOW_MAX_HEIGHT}
                  step={1}
                  required
                  value={heightDraft}
                  aria-invalid={showHeightError ? "true" : "false"}
                  aria-describedby={
                    showHeightError
                      ? `${windowRangeHintId} ${heightErrorId}`
                      : windowRangeHintId
                  }
                  data-testid="settings-window-height-input"
                  onChange={(e) => {
                    const next = e.target.value;
                    setHeightDraft(next);
                    if (
                      parseStrictIntInRange(
                        next,
                        WINDOW_MIN_HEIGHT,
                        WINDOW_MAX_HEIGHT
                      ) !== null
                    ) {
                      setLiveErrorAnnouncement("");
                    }
                  }}
                  onBlur={() => {
                    setHeightTouched(true);
                    if (
                      parseStrictIntInRange(
                        heightDraft,
                        WINDOW_MIN_HEIGHT,
                        WINDOW_MAX_HEIGHT
                      ) === null
                    ) {
                      setLiveErrorAnnouncement(
                        `${t("settings.general.windowCustomHeight")}: ${heightErrorText}`
                      );
                    }
                  }}
                  className={cn(
                    "h-(--control-md) tabular-nums",
                    showHeightError &&
                      "border-status-danger-border bg-status-danger-bg/40 focus:border-status-danger-border"
                  )}
                />
                {showHeightError && (
                  <p
                    id={heightErrorId}
                    data-testid="settings-window-height-error"
                    className="flex items-start gap-1 text-[11px] leading-[1.6] text-status-danger"
                  >
                    <AlertCircle
                      aria-hidden="true"
                      className="mt-0.5 h-3 w-3 shrink-0"
                    />
                    <span>{heightErrorText}</span>
                  </p>
                )}
              </div>

              <div className="sm:pt-[20px]">
                <Button
                  type="submit"
                  variant="secondary"
                  size="sm"
                  disabled={updateSettingsMutation.isPending}
                  data-testid="settings-window-custom-save"
                  className="h-(--control-md) w-full whitespace-nowrap sm:w-auto"
                >
                  {t("settings.general.windowCustomSave")}
                </Button>
              </div>
            </div>

            {customExceedsHostScreen && screenWorkArea && (
              <p
                data-testid="settings-window-clamp-note"
                className="text-[11px] leading-[1.6] tabular-nums text-status-warn"
              >
                {t("settings.general.windowCustomClampNote", {
                  screenW: screenWorkArea.width,
                  screenH: screenWorkArea.height,
                })}
              </p>
            )}
          </form>
        )}
      </div>

      <GeneralSwitchRow
        field="remember_window_geometry"
        value={settings.remember_window_geometry}
        label={t("settings.general.windowRemember")}
        description={t("settings.general.windowRememberDesc")}
        testId="settings-window-remember"
      />
      <GeneralSwitchRow
        field="firefox_disable_extension_auto_updates"
        value={settings.firefox_disable_extension_auto_updates ?? false}
        label={t("settings.general.firefoxExtAutoUpdates")}
        description={t("settings.general.firefoxExtAutoUpdatesDesc")}
        testId="settings-firefox-ext-auto-updates"
      />

      {/* Data Root */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
        <div className="min-w-0 flex-1">
          <div className="text-[12.5px] font-medium text-text-primary">
            {t("settings.general.dataRoot")}
          </div>
          <div
            data-testid="settings-data-root"
            className="mt-1 break-all rounded-[var(--radius-sm)] bg-bg-canvas/75 px-2.5 py-1 font-mono text-[11.5px] tabular-nums text-text-secondary select-all"
          >
            {bootstrap.data_root}
          </div>
        </div>
        <Button
          variant="secondary"
          size="sm"
          data-testid="settings-reveal-data-root"
          onClick={() => {
            void revealPathInFileManager(bootstrap.data_root);
          }}
        >
          <FolderOpen className="h-3.5 w-3.5" />
          {t("settings.general.revealDataRoot")}
        </Button>
      </div>

      {/* Runtime Mode */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
        <div className="text-[12.5px] font-medium text-text-primary">
          {t("settings.general.runtimeMode")}
        </div>
        <Badge
          data-testid="settings-runtime-mode"
          variant={
            isPortable
              ? vaultStatus.portable_unprotected
                ? "warn"
                : "accent"
              : "neutral"
          }
        >
          {isPortable
            ? t("statusBar.modePortable")
            : t("statusBar.modeInstalled")}
        </Badge>
      </div>

      <div
        data-testid="settings-about-section"
        className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5"
      >
        <div className="flex min-w-0 flex-1 items-center gap-3">
          <img
            src={brandIconLightUrl}
            alt=""
            aria-hidden="true"
            draggable={false}
            className="h-9 w-9 shrink-0 rounded-[var(--radius-md)] object-contain [filter:drop-shadow(0_3px_8px_rgba(0,0,0,0.12))] dark:hidden"
          />
          <img
            src={brandIconDarkUrl}
            alt=""
            aria-hidden="true"
            draggable={false}
            className="hidden h-9 w-9 shrink-0 rounded-[var(--radius-md)] object-contain [filter:drop-shadow(0_4px_10px_rgba(0,0,0,0.36))] dark:block"
          />
          <span className="text-[12.5px] font-semibold text-text-primary">
            {bootstrap.brand.app_name}
          </span>
        </div>

        {bootstrap.brand.repository_url && (
          <Button
            variant="secondary"
            size="sm"
            data-testid="settings-open-repo"
            onClick={() => {
              void openExternalUrl(bootstrap.brand.repository_url);
            }}
          >
            <ExternalLink className="h-3.5 w-3.5" />
            GitHub
          </Button>
        )}
      </div>
    </div>
  );
}
