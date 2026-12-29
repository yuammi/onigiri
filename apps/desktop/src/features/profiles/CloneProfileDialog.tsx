import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Copy, Cpu } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
} from "@/components/ui";
import { api, type ProfileRuntimeStatus } from "@/lib/api";
import { formatAppError } from "@/lib/errors";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface CloneProfileDialogProps {
  profileStatus?: ProfileRuntimeStatus;
}

export function CloneProfileDialog({
  profileStatus = "idle",
}: CloneProfileDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const profileId = useUiStore((s) => s.cloneModalProfileId);
  const profileName = useUiStore((s) => s.cloneModalProfileName);
  const closeCloneModal = useUiStore((s) => s.closeCloneModal);
  const liveStatuses = useUiStore((s) => s.liveStatuses);
  const pushToast = useUiStore((s) => s.pushToast);

  const [newName, setNewName] = React.useState("");
  const [copyProxy, setCopyProxy] = React.useState(false);
  const [copyExtensions, setCopyExtensions] = React.useState(true);
  const [copyCookies, setCopyCookies] = React.useState(false);
  const [copyTags, setCopyTags] = React.useState(true);
  const [submitting, setSubmitting] = React.useState(false);
  const [errorMessage, setErrorMessage] = React.useState<string | null>(null);

  const effectiveStatus =
    (profileId ? liveStatuses[profileId] : undefined) ?? profileStatus;
  const isRunning = effectiveStatus !== "idle" && effectiveStatus !== "crashed";

  React.useEffect(() => {
    if (profileId) {
      const base = (profileName ?? "").trim();
      setNewName(base ? `${base} (Copy)` : "");
      setCopyProxy(false);
      setCopyExtensions(true);
      setCopyCookies(false);
      setCopyTags(true);
      setErrorMessage(null);
      setSubmitting(false);
    }
  }, [profileId, profileName]);

  if (!profileId) {
    return null;
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setSubmitting(true);
    setErrorMessage(null);
    try {
      const cloned = await api.cloneProfile(profileId, {
        new_name: newName.trim() || null,
        copy_proxy: copyProxy,
        copy_extensions: copyExtensions,
        copy_cookies: isRunning ? false : copyCookies,
        copy_tags: copyTags,
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
      void queryClient.invalidateQueries({ queryKey: queryKeys.tags });
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxyUsageAll });
      pushToast({
        message: t("clone.clonedToast", { name: cloned.profile.name }),
        tone: "success",
      });
      closeCloneModal();
    } catch (err) {
      setErrorMessage(formatAppError(t, err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open={true}
      onOpenChange={(open) => {
        if (!open && !submitting) {
          closeCloneModal();
        }
      }}
    >
      <DialogContent
        aria-describedby={undefined}
        className="max-w-[440px]"
        closeLabel={t("common.close")}
        data-testid="clone-profile-dialog"
      >
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <DialogHeader>
            <div className="flex items-center gap-2">
              <Copy className="h-4 w-4 text-text-secondary" />
              <DialogTitle>{t("clone.title")}</DialogTitle>
            </div>
          </DialogHeader>

          <DialogBody className="space-y-4">
            <div className="space-y-1.5">
              <label
                htmlFor="clone-new-name"
                className="block text-[12px] font-medium text-text-primary"
              >
                {t("clone.newName")}
              </label>
              <Input
                id="clone-new-name"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder={t("clone.newNamePlaceholder")}
                autoFocus
              />
            </div>

            <div className="space-y-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/50 p-3">
              <label className="flex cursor-pointer items-center gap-2.5 text-[12px] text-text-primary">
                <input
                  type="checkbox"
                  checked={copyProxy}
                  onChange={(e) => setCopyProxy(e.target.checked)}
                  className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                />
                <span>{t("clone.copyProxy")}</span>
              </label>

              <label className="flex cursor-pointer items-center gap-2.5 text-[12px] text-text-primary">
                <input
                  type="checkbox"
                  checked={copyExtensions}
                  onChange={(e) => setCopyExtensions(e.target.checked)}
                  className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                />
                <span>{t("clone.copyExtensions")}</span>
              </label>

              <label
                className={
                  isRunning
                    ? "flex cursor-not-allowed items-center gap-2.5 text-[12px] text-text-muted"
                    : "flex cursor-pointer items-center gap-2.5 text-[12px] text-text-primary"
                }
              >
                <input
                  type="checkbox"
                  checked={isRunning ? false : copyCookies}
                  disabled={isRunning}
                  onChange={(e) => setCopyCookies(e.target.checked)}
                  className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                />
                <span>{t("clone.copyCookies")}</span>
              </label>

              {isRunning && (
                <div className="flex items-center gap-1.5 pl-6 text-[11px] text-status-warn">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>{t("clone.copyCookiesRunningHint")}</span>
                </div>
              )}

              <label className="flex cursor-pointer items-center gap-2.5 text-[12px] text-text-primary">
                <input
                  type="checkbox"
                  checked={copyTags}
                  onChange={(e) => setCopyTags(e.target.checked)}
                  className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                />
                <span>{t("clone.copyTags")}</span>
              </label>
            </div>

            <div className="flex items-start gap-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle px-3 py-2 text-[12px] leading-[1.6] text-text-secondary">
              <Cpu className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
              <span>{t("clone.freshHardwareNote")}</span>
            </div>

            {errorMessage && (
              <div className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] text-status-danger">
                {errorMessage}
              </div>
            )}
          </DialogBody>

          <DialogFooter>
            <Button
              variant="secondary"
              size="sm"
              disabled={submitting}
              onClick={closeCloneModal}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              loading={submitting}
            >
              {t("clone.cloneBtn")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
