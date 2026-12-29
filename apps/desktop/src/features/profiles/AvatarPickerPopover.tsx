import { SQUIRCLE_RADIUS_CLASSES } from "@/components/ui/ProfileAvatar";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { Check, Pencil, RotateCcw, Search, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Button,
  Popover,
  PopoverContent,
  PopoverTrigger,
  ProfileAvatar,
  type ProfileAvatarSize,
} from "@/components/ui";
import type { TargetOs } from "@/lib/api";
import {
  AVATAR_GLAZE_COLORS,
  extractFirstEmojiToken,
  FLUENT_EMOJIS,
  GENERIC_ICON_MAP,
  GENERIC_ICONS,
  parseAvatarIconToken,
  PLATFORM_ICON_MAP,
  PLATFORM_ICONS,
  type PlatformCategory,
} from "@/lib/avatarCatalog";
import { cn } from "@/lib/cn";
import { useUiStore } from "@/stores/uiStore";

type PickerTab = "platform" | "icon" | "emoji";

const PLATFORM_CATEGORY_ORDER: readonly PlatformCategory[] = [
  "social",
  "commerce",
  "dev_ai",
  "lifestyle",
];

export interface AvatarPickerPopoverProps {
  name: string;
  color: string | null;
  avatarIcon: string | null;
  targetOs?: TargetOs | null;
  disabled?: boolean;
  size?: ProfileAvatarSize;
  testId?: string;
  onChangeAvatarIcon: (next: string | null) => void;
  onChangeColor: (next: string | null) => void;
}

export function AvatarPickerPopover({
  name,
  color,
  avatarIcon,
  targetOs,
  disabled = false,
  size = "lg",
  testId = "avatar-picker-trigger",
  onChangeAvatarIcon,
  onChangeColor,
}: AvatarPickerPopoverProps) {
  const { t } = useTranslation();
  const selectionPill = useSelectionPill();
  const colorRing = useSelectionPill("glaze");
  const profileAvatarShape = useUiStore((s) => s.profileAvatarShape);
  const [open, setOpen] = React.useState(false);
  const [activeTab, setActiveTab] = React.useState<PickerTab>("platform");
  const [query, setQuery] = React.useState("");
  const [customEmojiDraft, setCustomEmojiDraft] = React.useState("");
  const searchInputRef = React.useRef<HTMLInputElement | null>(null);

  const parsedCurrent = React.useMemo(
    () => parseAvatarIconToken(avatarIcon),
    [avatarIcon]
  );

  const isPlatformIcon = parsedCurrent?.kind === "platform";
  const triggerRadiusClass =
    profileAvatarShape === "circle" ? "rounded-full" : SQUIRCLE_RADIUS_CLASSES[size];

  const handleOpenChange = React.useCallback(
    (next: boolean) => {
      if (disabled) return;
      if (next) {
        setActiveTab(parsedCurrent ? parsedCurrent.kind : "platform");
      }
      setOpen(next);
    },
    [disabled, parsedCurrent]
  );

  React.useEffect(() => {
    if (!open) {
      setQuery("");
      setCustomEmojiDraft("");
    }
  }, [open]);

  const currentSummary = React.useMemo(() => {
    if (!parsedCurrent) return t("avatar.usingDefault");
    if (parsedCurrent.kind === "platform") {
      return PLATFORM_ICON_MAP.get(parsedCurrent.slug)?.label ?? parsedCurrent.slug;
    }
    if (parsedCurrent.kind === "icon") {
      const def = GENERIC_ICON_MAP.get(parsedCurrent.slug);
      return def ? t(def.labelKey) : parsedCurrent.slug;
    }
    return parsedCurrent.glyph;
  }, [parsedCurrent, t]);

  const normalizedQuery = query.trim().toLowerCase();

  const filteredPlatforms = React.useMemo(() => {
    if (!normalizedQuery) return PLATFORM_ICONS;
    return PLATFORM_ICONS.filter((item) => {
      if (item.label.toLowerCase().includes(normalizedQuery)) return true;
      if (item.slug.includes(normalizedQuery)) return true;
      if (item.keywords?.toLowerCase().includes(normalizedQuery)) return true;
      return false;
    });
  }, [normalizedQuery]);

  const groupedPlatforms = React.useMemo(() => {
    return PLATFORM_CATEGORY_ORDER.map((category) => ({
      category,
      items: PLATFORM_ICONS.filter((item) => item.category === category),
    }));
  }, []);

  const previewName = name.trim() || "P";

  const handleSelectToken = (token: string) => {
    onChangeAvatarIcon(token);
    setOpen(false);
  };

  const handleApplyCustomEmoji = () => {
    const token = extractFirstEmojiToken(customEmojiDraft);
    if (!token) return;
    onChangeAvatarIcon(token);
    setCustomEmojiDraft("");
    setOpen(false);
  };

  const canApplyCustomEmoji = extractFirstEmojiToken(customEmojiDraft) !== null;

  const tabMeta: ReadonlyArray<{ id: PickerTab; label: string; count: number }> = [
    { id: "platform", label: t("avatar.tabs.platform"), count: PLATFORM_ICONS.length },
    { id: "icon", label: t("avatar.tabs.icon"), count: GENERIC_ICONS.length },
    { id: "emoji", label: t("avatar.tabs.emoji"), count: FLUENT_EMOJIS.length },
  ];

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <button
          type="button"
          disabled={disabled}
          data-testid={testId}
          title={t("avatar.pickTooltip")}
          aria-label={t("avatar.pickAriaLabel", { current: currentSummary })}
          className={cn(
            "group relative inline-flex shrink-0 cursor-pointer items-center justify-center transition-transform focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60 active:scale-[0.96]",
            triggerRadiusClass,
            disabled && "cursor-not-allowed opacity-60"
          )}
        >
          <ProfileAvatar
            name={previewName}
            color={color}
            avatarIcon={avatarIcon}
            targetOs={targetOs}
            status="idle"
            size={size}
            className="transition-opacity group-hover:opacity-90"
          />
          <span
            aria-hidden="true"
            className="pointer-events-none absolute -bottom-0.5 -right-0.5 flex h-3.5 w-3.5 items-center justify-center rounded-full bg-bg-surface text-text-secondary shadow-[0_1px_2px_rgba(0,0,0,0.18)] ring-1 ring-border-hairline transition-colors group-hover:bg-cta-primary-bg group-hover:text-cta-primary-text"
          >
            <Pencil className="h-[8px] w-[8px]" strokeWidth={2.4} />
          </span>
        </button>
      </PopoverTrigger>

      <PopoverContent
        align="start"
        sideOffset={8}
        collisionPadding={12}
        data-testid="avatar-picker-popover"
        onOpenAutoFocus={(e) => {
          if (activeTab === "platform") {
            e.preventDefault();
            searchInputRef.current?.focus();
          }
        }}
        onWheel={(e) => e.stopPropagation()}
        className="z-[70] flex h-[min(420px,var(--radix-popover-content-available-height))] w-[min(340px,calc(100vw-24px))] flex-col overflow-hidden p-0"
      >
        {/* Header: current selection + 1-click reset to global default */}
        <div className="flex shrink-0 items-center justify-between gap-2 px-3 py-2.5">
          <div className="flex min-w-0 items-center gap-2">
            <ProfileAvatar
              name={previewName}
              color={color}
              avatarIcon={avatarIcon}
              targetOs={targetOs}
              status="idle"
              size="sm"
            />
            <div className="min-w-0">
              <div className="truncate text-[12px] font-semibold leading-[15px] text-text-primary">
                {t("avatar.pickerTitle")}
              </div>
              <div className="truncate text-[10.5px] leading-[14px] text-text-muted">
                {currentSummary}
              </div>
            </div>
          </div>

          {avatarIcon !== null && (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              data-testid="avatar-picker-reset"
              onClick={() => onChangeAvatarIcon(null)}
              className="shrink-0 gap-1 px-2 text-[11px] text-text-secondary hover:text-text-primary"
            >
              <RotateCcw className="h-3 w-3" />
              {t("avatar.resetDefault")}
            </Button>
          )}
        </div>

        {/* Glaze Color Strip (subtly dimmed when a fixed-brand platform:* icon is active) */}
        <div
          data-testid="avatar-color-strip"
          data-color-dimmed={isPlatformIcon ? "true" : undefined}
          className={cn(
            "flex shrink-0 items-center justify-between gap-1.5 px-3 py-2 transition-opacity",
            isPlatformIcon && "opacity-45 hover:opacity-80 focus-within:opacity-80"
          )}
        >
          <button
            type="button"
            data-testid="avatar-color-auto"
            onClick={() => onChangeColor(null)}
            className={cn(
              "inline-flex h-[22px] shrink-0 items-center rounded-[var(--radius-sm)] px-2 text-[10.5px] transition-colors",
              color === null
                ? "cfm-pill-lifted font-medium text-text-primary"
                : "bg-[var(--tint-hover)] text-text-secondary hover:text-text-primary"
            )}
          >
            {t("avatar.colorAuto")}
          </button>

          <div className="flex items-center gap-1.5">
            {AVATAR_GLAZE_COLORS.map((hex) => {
              const selected = color?.toLowerCase() === hex.toLowerCase();
              return (
                <button
                  key={hex}
                  type="button"
                  aria-label={hex}
                  aria-pressed={selected}
                  data-testid={`avatar-color-${hex.slice(1)}`}
                  onClick={() => onChangeColor(hex)}
                  className={cn(
                    "relative flex h-[19px] w-[19px] items-center justify-center rounded-full transition-transform",
                    !selected && "opacity-85 hover:scale-105 hover:opacity-100"
                  )}
                  style={{ backgroundColor: hex }}
                >
                  {selected && colorRing}
                  {selected && (
                    <Check className="h-2.5 w-2.5 text-white" strokeWidth={2.8} />
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* 3-Tab Segmented Switcher */}
        <div className="shrink-0 px-3 pt-2.5 pb-1.5">
          <div
            role="tablist"
            aria-label={t("avatar.pickerTitle")}
            className="grid grid-cols-3 cfm-segments"
          >
            {tabMeta.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  data-testid={`avatar-tab-${tab.id}`}
                  onClick={() => setActiveTab(tab.id)}
                  className={cn(
                    "relative isolate",
                    "inline-flex h-[25px] items-center justify-center gap-1 rounded-full px-1.5 text-[11px] transition-colors",
                    active
                      ? "font-medium text-text-primary"
                      : "text-text-secondary hover:text-text-primary"
                  )}
                >
                  {active && selectionPill}
                  <span className="truncate">{tab.label}</span>
                  <span className="text-[9.5px] tabular-nums text-text-muted">
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>

          {activeTab === "platform" && (
            <div className="relative mt-2">
              <Search
                aria-hidden="true"
                className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-text-muted"
              />
              <input
                ref={searchInputRef}
                type="text"
                autoComplete="off"
                spellCheck={false}
                data-testid="avatar-platform-search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("avatar.searchPlaceholder")}
                className="h-(--control-sm) w-full rounded-[var(--radius-sm)] bg-[var(--tint-input)] pr-7 pl-7.5 text-[11.5px] text-text-primary ring-1 ring-border-hairline placeholder:text-text-muted focus:bg-bg-surface focus:outline-none focus:ring-border-strong"
              />
              {query && (
                <button
                  type="button"
                  aria-label={t("common.clear")}
                  onClick={() => setQuery("")}
                  className="absolute top-1/2 right-1.5 flex h-4 w-4 -translate-y-1/2 items-center justify-center rounded-full text-text-muted hover:bg-[var(--tint-hover)] hover:text-text-primary"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>
          )}
        </div>

        {/* Scrollable Icon Grid */}
        <div className="min-h-0 flex-1 overflow-y-auto px-3 pt-1 pb-2.5">
          {activeTab === "platform" &&
            (normalizedQuery ? (
              filteredPlatforms.length > 0 ? (
                <div className="grid grid-cols-5 gap-1">
                  {filteredPlatforms.map((pf) => {
                    const token = `platform:${pf.slug}`;
                    const active = avatarIcon === token;
                    return (
                      <button
                        key={pf.slug}
                        type="button"
                        title={pf.label}
                        aria-label={pf.label}
                        aria-pressed={active}
                        data-testid={`avatar-opt-platform-${pf.slug}`}
                        onClick={() => handleSelectToken(token)}
                        className={cn(
                          "flex flex-col items-center gap-1 rounded-[var(--radius-sm)] px-1 py-1.5 transition-colors",
                          active
                            ? "bg-[var(--tint-active)] ring-[1.5px] ring-cta-primary-bg/75"
                            : "hover:bg-[var(--tint-hover)]"
                        )}
                      >
                        <ProfileAvatar
                          name={pf.label}
                          avatarIcon={token}
                          status="idle"
                          size="md"
                        />
                        <span className="w-full truncate text-center text-[9.5px] leading-[12px] text-text-secondary">
                          {pf.label}
                        </span>
                      </button>
                    );
                  })}
                </div>
              ) : (
                <div className="py-8 text-center text-[11.5px] text-text-muted">
                  {t("avatar.noMatches")}
                </div>
              )
            ) : (
              <div className="space-y-3">
                {groupedPlatforms.map(({ category, items }) => (
                  <div key={category} className="space-y-1">
                    <div className="px-0.5 text-[10px] font-medium text-text-muted">
                      {t(`avatar.categories.${category}`)}
                    </div>
                    <div className="grid grid-cols-5 gap-1">
                      {items.map((pf) => {
                        const token = `platform:${pf.slug}`;
                        const active = avatarIcon === token;
                        return (
                          <button
                            key={pf.slug}
                            type="button"
                            title={pf.label}
                            aria-label={pf.label}
                            aria-pressed={active}
                            data-testid={`avatar-opt-platform-${pf.slug}`}
                            onClick={() => handleSelectToken(token)}
                            className={cn(
                              "flex flex-col items-center gap-1 rounded-[var(--radius-sm)] px-1 py-1.5 transition-colors",
                              active
                                ? "bg-[var(--tint-active)] ring-[1.5px] ring-cta-primary-bg/75"
                                : "hover:bg-[var(--tint-hover)]"
                            )}
                          >
                            <ProfileAvatar
                              name={pf.label}
                              avatarIcon={token}
                              status="idle"
                              size="md"
                            />
                            <span className="w-full truncate text-center text-[9.5px] leading-[12px] text-text-secondary">
                              {pf.label}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            ))}

          {activeTab === "icon" && (
            <div className="grid grid-cols-4 gap-1.5 pt-0.5">
              {GENERIC_ICONS.map((item) => {
                const token = `icon:${item.slug}`;
                const label = t(item.labelKey);
                const active = avatarIcon === token;
                return (
                  <button
                    key={item.slug}
                    type="button"
                    title={label}
                    aria-label={label}
                    aria-pressed={active}
                    data-testid={`avatar-opt-icon-${item.slug}`}
                    onClick={() => handleSelectToken(token)}
                    className={cn(
                      "flex flex-col items-center gap-1 rounded-[var(--radius-sm)] px-1 py-1.5 transition-colors",
                      active
                        ? "bg-[var(--tint-active)] ring-[1.5px] ring-cta-primary-bg/75"
                        : "hover:bg-[var(--tint-hover)]"
                    )}
                  >
                    <ProfileAvatar
                      name={previewName}
                      color={color}
                      avatarIcon={token}
                      status="idle"
                      size="md"
                    />
                    <span className="w-full truncate text-center text-[10px] leading-[13px] text-text-secondary">
                      {label}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {activeTab === "emoji" && (
            <div className="grid grid-cols-6 gap-1 pt-0.5">
              {FLUENT_EMOJIS.map((item) => {
                const token = `emoji:${item.emoji}`;
                const active = avatarIcon === token;
                return (
                  <button
                    key={item.slug}
                    type="button"
                    title={`${item.label} (${item.emoji})`}
                    aria-label={item.label}
                    aria-pressed={active}
                    data-testid={`avatar-opt-emoji-${item.slug}`}
                    onClick={() => handleSelectToken(token)}
                    className={cn(
                      "flex items-center justify-center rounded-[var(--radius-md)] p-1.5 transition-colors",
                      active
                        ? "bg-[var(--tint-active)] ring-[1.5px] ring-cta-primary-bg/75"
                        : "hover:bg-[var(--tint-hover)]"
                    )}
                  >
                    <ProfileAvatar
                      name={previewName}
                      color={color}
                      avatarIcon={token}
                      status="idle"
                      size="md"
                    />
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Custom Unicode Emoji Footer */}
        {activeTab === "emoji" && (
          <div className="flex shrink-0 items-center gap-1.5 px-3 py-2">
            <input
              type="text"
              autoComplete="off"
              data-testid="avatar-custom-emoji-input"
              value={customEmojiDraft}
              onChange={(e) => setCustomEmojiDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  e.stopPropagation();
                  handleApplyCustomEmoji();
                }
              }}
              placeholder={t("avatar.customEmojiPlaceholder")}
              className="h-(--control-sm) min-w-0 flex-1 rounded-[var(--radius-sm)] bg-[var(--tint-input)] px-2.5 text-[11.5px] text-text-primary ring-1 ring-border-hairline placeholder:text-text-muted focus:bg-bg-surface focus:outline-none focus:ring-border-strong"
            />
            <Button
              type="button"
              variant="secondary"
              size="xs"
              disabled={!canApplyCustomEmoji}
              data-testid="avatar-custom-emoji-apply"
              onClick={handleApplyCustomEmoji}
              className="h-(--control-sm) shrink-0 px-2.5"
            >
              {t("avatar.apply")}
            </Button>
          </div>
        )}
      </PopoverContent>
    </Popover>
  );
}
