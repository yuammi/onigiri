import { Keyboard } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui";
import { cn } from "@/lib/cn";
import {
  formatShortcutKeys,
  SHORTCUTS,
  type ShortcutDef,
  type ShortcutGroup,
} from "@/lib/shortcuts";
import { useUiStore } from "@/stores/uiStore";

const LEFT_COLUMN_GROUPS: readonly ShortcutGroup[] = ["actions", "navigation"];

function ShortcutRow({ item }: { item: ShortcutDef }) {
  const { t } = useTranslation();
  const keys = formatShortcutKeys(item.id);
  const label = t(item.labelKey);

  return (
    <div className="flex min-w-0 items-center justify-between gap-2.5 rounded-[var(--radius-sm)] px-2 py-1.5 text-[12px]">
      <span title={label} className="min-w-0 truncate text-text-primary">
        {label}
      </span>
      <span className="inline-flex shrink-0 items-center gap-0.5">
        {keys.map((token, idx) => (
          <kbd
            key={`${item.id}-${idx}`}
            className="inline-flex min-w-[20px] items-center justify-center rounded-[5px] bg-bg-surface px-1.5 py-0.5 font-mono text-[10px] font-medium text-text-secondary shadow-[0_1px_0_var(--border-hairline),inset_0_0_0_1px_var(--border-hairline)]"
          >
            {token}
          </kbd>
        ))}
      </span>
    </div>
  );
}

function ShortcutSection({
  group,
  horizontal = false,
  className,
  cardClassName,
}: {
  group: ShortcutGroup;
  horizontal?: boolean;
  className?: string;
  cardClassName?: string;
}) {
  const { t } = useTranslation();
  const items = SHORTCUTS.filter((s) => s.group === group);
  if (items.length === 0) return null;

  return (
    <section className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.06em] text-text-muted">
        {t(`shortcuts.groups.${group}`)}
      </h3>
      <div
        className={cn(
          horizontal
            ? "grid grid-cols-1 gap-1 sm:grid-cols-3"
            : "flex flex-col gap-0.5",
          "rounded-[var(--radius-md)] bg-[var(--tint-subtle)] p-2",
          cardClassName
        )}
      >
        {items.map((item) => (
          <ShortcutRow key={item.id} item={item} />
        ))}
      </div>
    </section>
  );
}

/**
 * Keyboard shortcuts cheat sheet (`Ctrl+/` / `⌘/`) driven directly from the
 * single-source shortcut registry in `@/lib/shortcuts`.
 *
 * Balances column density by pairing General (2) + Navigation (5) alongside
 * Profiles (8), with Display Zoom (3) laid out as a compact horizontal row
 * underneath so there is zero empty vertical void.
 */
export function ShortcutsDialog() {
  const { t } = useTranslation();
  const open = useUiStore((s) => s.shortcutsDialogOpen);
  const setOpen = useUiStore((s) => s.setShortcutsDialogOpen);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent
        aria-describedby={undefined}
        data-testid="shortcuts-dialog"
        closeLabel={t("common.close")}
        className="flex max-h-[85vh] w-[calc(100vw-32px)] max-w-[640px] flex-col overflow-hidden"
      >
        <DialogHeader className="shrink-0">
          <DialogTitle className="inline-flex items-center gap-2">
            <Keyboard className="h-4 w-4 text-text-muted" />
            <span>{t("shortcuts.title")}</span>
          </DialogTitle>
        </DialogHeader>

        <DialogBody className="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 sm:items-stretch">
            <div className="flex min-w-0 flex-col gap-4">
              {LEFT_COLUMN_GROUPS.map((group) => (
                <ShortcutSection key={group} group={group} />
              ))}
            </div>
            <ShortcutSection
              group="profiles"
              className="h-full"
              cardClassName="sm:flex-1 sm:justify-between"
            />
          </div>

          <ShortcutSection group="view" horizontal />
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
