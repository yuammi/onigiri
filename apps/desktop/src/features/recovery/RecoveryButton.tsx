import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { History } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button, ConfirmDialog } from "@/components/ui";
import { api } from "@/lib/api";
import { mayExitApp } from "@/lib/beforeAppExit";
import { DEFAULT_BRAND } from "@/lib/brand";
import { normalizeToCfmAppError } from "@/lib/errors";

export function RecoveryButton() {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const launch = useMutation({
    mutationFn: async () => {
      if (await mayExitApp()) await api.openRecoveryCenter();
      setOpen(false);
    },
  });
  const busy = normalizeToCfmAppError(launch.error).params.reason === "database_busy";
  return (
    <>
      <Button size="sm" onClick={() => { launch.reset(); setOpen(true); }}>
        <History className="h-3.5 w-3.5" />
        {t("recovery.title")}
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={t("recovery.launch")}
        description={launch.isError
          ? t(busy ? "recovery.errors.database_busy" : "recovery.errors.launch")
          : t("recovery.leave", { binary: DEFAULT_BRAND.binary_name })}
        confirmLabel={t(launch.isError ? "common.retry" : "recovery.launch")}
        loading={launch.isPending}
        variant="primary"
        onConfirm={() => launch.mutate()}
      />
    </>
  );
}
