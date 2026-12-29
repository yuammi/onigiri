import * as React from "react";
import { AlertTriangle, ShieldAlert } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui";
import { api, type AppCloseRequested } from "@/lib/api";
import { formatAppError } from "@/lib/errors";
import { useUiStore } from "@/stores/uiStore";

export interface ManagerExitGuardDialogProps {
  /** Optional controlled override (primarily for isolated unit testing). */
  payload?: AppCloseRequested | null;
  onClose?: () => void;
}

export function ManagerExitGuardDialog({
  payload,
  onClose,
}: ManagerExitGuardDialogProps = {}) {
  const { t } = useTranslation();

  const storeExitGuard = useUiStore((s) => s.exitGuard);
  const setExitGuard = useUiStore((s) => s.setExitGuard);
  const pushToast = useUiStore((s) => s.pushToast);

  const activePayload = payload !== undefined ? payload : storeExitGuard;
  const canBackground = activePayload?.can_background === true;
  const hasRunning = (activePayload?.running_count ?? 0) > 0;
  const hasProfileNames = (activePayload?.running_profile_names.length ?? 0) > 0;
  const showKillSwitchWarning = hasRunning && !canBackground;
  const [pendingAction, setPendingAction] = React.useState<
    "stop" | "detach" | "background" | null
  >(null);
  const busy = React.useRef(false);
  const cancelButton = React.useRef<HTMLButtonElement>(null);
  const [trayError, setTrayError] = React.useState(false);

  const dismiss = () => {
    setTrayError(false);
    if (onClose) onClose();
    else setExitGuard(null);
  };

  const handleAction = async (action: "stop" | "detach" | "background") => {
    if (busy.current) return;
    busy.current = true;
    setTrayError(false);
    try {
      if (action === "background") {
        // Hide only: keep this window, its state, managed browsers and services intact.
        setPendingAction(action);
        await api.hideAppToTray(t("exitGuard.trayRestore"), t("exitGuard.trayQuit"));
      } else {
        setPendingAction(action);
        await api.confirmAppExit(action === "stop");
      }
      dismiss();
    } catch (err) {
      if (action === "background") setTrayError(true);
      else pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      busy.current = false;
      setPendingAction(null);
    }
  };

  return (
    <Dialog
      open={activePayload !== null}
      onOpenChange={(open) => {
        if (!open && !busy.current) dismiss();
      }}
    >
      <DialogContent
        className="max-w-[460px]"
        closeLabel={t("common.close")}
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          cancelButton.current?.focus();
        }}
        data-testid="manager-exit-guard-dialog"
      >
        <DialogHeader className="pb-0">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-status-warn" />
            <DialogTitle>
              {t(canBackground || !hasRunning ? "exitGuard.chooseTitle" : "exitGuard.title")}
            </DialogTitle>
          </div>
          <DialogDescription>
            {canBackground
              ? t(hasRunning ? "exitGuard.backgroundRunningHint" : "exitGuard.backgroundIdleHint", {
                  count: activePayload?.running_count ?? 0,
                })
              : t(hasRunning ? "exitGuard.description" : "exitGuard.quitOnlyHint", {
                  count: activePayload?.running_count ?? 0,
                })}
          </DialogDescription>
        </DialogHeader>

        {(hasProfileNames || showKillSwitchWarning || trayError) && (
          <DialogBody className="space-y-2 px-5 pt-3 pb-0" data-testid="exit-guard-details">
            {hasProfileNames && activePayload && (
              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                  {t("exitGuard.runningListLabel")}
                </div>
                <ul className="max-h-36 overflow-y-auto rounded-[var(--radius-md)] bg-bg-surface-subtle">
                  {activePayload.running_profile_names.map((name, idx) => (
                    <li
                      key={`${name}-${idx}`}
                      className="flex items-center gap-2 px-3 py-1.5 text-[12px] text-text-primary"
                    >
                      <span
                        aria-hidden="true"
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-status-ok"
                      />
                      <span className="truncate">{name}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {showKillSwitchWarning && (
              <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg p-3 text-[12px] leading-[1.6] text-text-primary">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-status-warn" />
                <p>{t("exitGuard.killSwitchWarning")}</p>
              </div>
            )}
            {trayError && <p role="alert">{t("exitGuard.trayFailed")}</p>}
          </DialogBody>
        )}

        <DialogFooter className="flex-wrap gap-2 pt-4 pb-4">
          <Button
            ref={cancelButton}
            variant="ghost"
            size="sm"
            disabled={pendingAction !== null}
            onClick={dismiss}
          >
            {t("exitGuard.cancel")}
          </Button>
          {canBackground ? (
            <Button
              variant="secondary"
              size="sm"
              disabled={pendingAction !== null}
              loading={pendingAction === "background"}
              onClick={() => void handleAction("background")}
            >
              {t("exitGuard.background")}
            </Button>
          ) : hasRunning && (
            <Button
              variant="secondary"
              size="sm"
              disabled={pendingAction !== null}
              loading={pendingAction === "detach"}
              onClick={() => void handleAction("detach")}
            >
              {t("exitGuard.detachAndExit")}
            </Button>
          )}
          <Button
            variant="danger-outline"
            size="sm"
            disabled={pendingAction !== null}
            loading={pendingAction === "stop"}
            onClick={() => void handleAction("stop")}
          >
            {t(canBackground || !hasRunning ? "exitGuard.quitCompletely" : "exitGuard.stopAndExit")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
