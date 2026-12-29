import { AlertTriangle, CheckCircle2, Info, X, XCircle } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/lib/cn";
import { useUiStore, type ToastTone } from "@/stores/uiStore";

const toneStyles: Record<ToastTone, string> = {
  default: "border-border-hairline text-text-primary",
  success: "border-status-ok-border text-text-primary",
  warning: "border-status-warn-border text-text-primary",
  danger: "border-status-danger-border text-text-primary",
};

function ToneIcon({ tone }: { tone: ToastTone }) {
  switch (tone) {
    case "success":
      return <CheckCircle2 className="h-4 w-4 shrink-0 text-status-ok" />;
    case "warning":
      return <AlertTriangle className="h-4 w-4 shrink-0 text-status-warn" />;
    case "danger":
      return <XCircle className="h-4 w-4 shrink-0 text-status-danger" />;
    case "default":
      return <Info className="h-4 w-4 shrink-0 text-accent" />;
  }
}

export function ToastViewport() {
  const { t } = useTranslation();
  const toasts = useUiStore((s) => s.toasts);
  const setToastPaused = useUiStore((s) => s.setToastPaused);
  const dismissToast = useUiStore((s) => s.dismissToast);
  const bottomDockVisible = useUiStore((s) => s.bottomDockVisible);
  const kernelDownload = useUiStore((s) => s.kernelDownload);
  const activeNav = useUiStore((s) => s.activeNav);
  const activeSettingsSection = useUiStore((s) => s.activeSettingsSection);

  if (toasts.length === 0) {
    return null;
  }

  const downloadPillVisible =
    kernelDownload !== null &&
    !(activeNav === "settings" && activeSettingsSection === "kernels");
  const liftAboveBottomChrome = bottomDockVisible || downloadPillVisible;

  return (
    <div
      aria-live="polite"
      aria-atomic="false"
      className={cn(
        "pointer-events-none fixed right-4 z-[60] flex max-h-[calc(100%-140px)] -m-3 p-3 overflow-y-auto overscroll-contain w-[min(384px,calc(100%-8px))] flex-col gap-2 motion-safe:transition-[bottom] motion-safe:duration-150",
        liftAboveBottomChrome ? "bottom-[96px]" : "bottom-[44px]"
      )}
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          role="status"
          onPointerEnter={(e) => {
            if (e.pointerType !== "touch") setToastPaused(toast.id, "pointer", true);
          }}
          onPointerLeave={() => setToastPaused(toast.id, "pointer", false)}
          onPointerCancel={() => setToastPaused(toast.id, "pointer", false)}
          onFocus={() => setToastPaused(toast.id, "focus", true)}
          onBlur={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget)) setToastPaused(toast.id, "focus", false);
          }}
          data-toast-tone={toast.tone}
          className={cn(
            "cfm-toast cfm-material-popover pointer-events-auto flex shrink-0 items-start gap-2.5 rounded-[var(--radius-popover)] border px-3.5 py-2.5 text-[12px] leading-[1.6] shadow-popover",
            toneStyles[toast.tone]
          )}
        >
          <ToneIcon tone={toast.tone} />
          <div className="min-w-0 flex-1">
            {toast.title && (
              <div className="font-semibold text-text-primary [overflow-wrap:anywhere]">
                {toast.title}
              </div>
            )}
            <div className="max-h-[30vh] overflow-y-auto overscroll-contain text-pretty text-text-secondary [overflow-wrap:anywhere]">
              {toast.message}
            </div>
            {toast.actionLabel && toast.onAction && (
              <button
                type="button"
                data-testid="toast-action-btn"
                onClick={() => {
                  toast.onAction?.();
                  dismissToast(toast.id);
                }}
                className="cfm-press mt-1.5 inline-flex min-h-6 items-center rounded-full bg-[var(--tint-hover)] px-2.5 py-0.5 text-[11px] font-medium text-text-primary transition-colors hover:bg-[var(--tint-active)]"
              >
                {toast.actionLabel}
              </button>
            )}
          </div>
          <button
            type="button"
            aria-label={t("common.close")}
            onClick={() => dismissToast(toast.id)}
            className="inline-flex size-6 shrink-0 items-center justify-center rounded-[var(--radius-sm)] text-text-muted hover:bg-bg-surface-hover hover:text-text-primary transition-colors"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
