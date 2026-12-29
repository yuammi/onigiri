import { useTranslation } from "react-i18next";
import { Button } from "./Button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "./Dialog";

export interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: "primary" | "danger";
  loading?: boolean;
  onConfirm: () => void | Promise<void>;
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  cancelLabel,
  variant = "danger",
  loading = false,
  onConfirm,
}: ConfirmDialogProps) {
  const { t } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-w-[420px] rounded-[var(--radius-lg)] p-[22px]"
        showCloseButton={false}
      >
        <DialogHeader className="p-0">
          <DialogTitle className="text-[16px] leading-[1.5] [overflow-wrap:anywhere]">
            {title}
          </DialogTitle>
        </DialogHeader>
        <DialogBody className="mt-[10px] p-0">
          <DialogDescription className="text-[13px] [overflow-wrap:anywhere]">
            {description}
          </DialogDescription>
        </DialogBody>
        <DialogFooter className="mt-[18px] flex-wrap gap-2.5 p-0">
          <Button
            variant="ghost"
            size="sm"
            disabled={loading}
            onClick={() => onOpenChange(false)}
          >
            {cancelLabel ?? t("common.cancel")}
          </Button>
          <Button
            variant={variant}
            size="sm"
            loading={loading}
            onClick={() => {
              void onConfirm();
            }}
          >
            {confirmLabel ?? t("common.confirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
