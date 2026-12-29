import { useTranslation } from "react-i18next";
import { AlertCircle, ChevronRight, X } from "lucide-react";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/Popover";
import { formatAppError, type CfmAppError } from "@/lib/errors";
import { useUiStore } from "@/stores/uiStore";

export function LaunchIssue({ id, error }: { id: string; error: CfmAppError }) {
  const { t } = useTranslation();
  const label = t("profiles.launchFailed");
  const reason = formatAppError(t, error);
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button type="button" className="cfm-launch-issue" data-no-dblclick="true">
          <AlertCircle aria-hidden size={13} className="shrink-0" />
          <span role="status" className="truncate">
            <span className="sr-only">{label} · </span>{reason}
          </span>
          <ChevronRight aria-hidden size={12} className="shrink-0" />
        </button>
      </PopoverTrigger>
      <PopoverContent
        data-testid="launch-issue-details"
        side="top"
        aria-label={label}
        data-no-dblclick="true"
        className="w-72 text-[13px]"
      >
        <div className="flex items-center justify-between gap-2">
          <strong className="text-status-danger">{label}</strong>
          <button
            className="cfm-press rounded-full p-1 hover:bg-status-danger-bg"
            type="button"
            aria-label={t("common.close")}
            onClick={() => {
              const row = document.querySelector<HTMLElement>(`[data-profile-id="${CSS.escape(id)}"]`);
              useUiStore.getState().setLaunchIssue(id, null);
              row?.querySelector<HTMLElement>(".cfm-launch")?.focus({ preventScroll: true });
            }}
          >
            <X size={14} />
          </button>
        </div>
        <p className="mt-1 select-text [overflow-wrap:anywhere]">{reason}</p>
      </PopoverContent>
    </Popover>
  );
}
