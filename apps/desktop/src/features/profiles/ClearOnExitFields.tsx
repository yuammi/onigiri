import { useId } from "react";
import { useTranslation } from "react-i18next";
import { Switch } from "@/components/ui";
import type { ClearOnExit } from "@/lib/bindings";

export function ClearOnExitFields({
  value,
  onChange,
}: {
  value: ClearOnExit;
  onChange: (value: ClearOnExit) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <section aria-labelledby={id} className="space-y-3" data-testid="clear-on-exit">
      <div>
        <h3 id={id} className="text-[13px] font-semibold text-text-primary">
          {t("profileDrawer.clearOnExit.title")}
        </h3>
        <p className="mt-1 text-[11.5px] leading-[1.6] text-text-muted">
          {t("profileDrawer.clearOnExit.hint")}
        </p>
      </div>
      {(["cookies", "history", "cache"] as const).map((key) => (
        <div key={key} className="flex items-center justify-between gap-4">
          <div>
            <label htmlFor={id + key} className="cursor-pointer text-[12.5px] font-medium text-text-primary">
              {t(`profileDrawer.clearOnExit.${key}`)}
            </label>
            <p id={id + key + "-hint"} className="mt-1 text-[11.5px] leading-[1.6] text-text-muted">
              {t(`profileDrawer.clearOnExit.${key}Hint`)}
            </p>
          </div>
          <Switch
            id={id + key}
            data-testid={`clear-on-exit-${key}`}
            aria-describedby={id + key + "-hint"}
            checked={Boolean(value[key])}
            onCheckedChange={(next) => onChange({ ...value, [key]: next })}
          />
        </div>
      ))}
    </section>
  );
}
