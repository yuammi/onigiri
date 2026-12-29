import * as React from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Textarea,
} from "@/components/ui";
import {
  api,
  type BatchImportProxyResult,
  type ProxyBatchLineError,
} from "@/lib/api";
import { formatAppError } from "@/lib/errors";
import { queryKeys } from "@/lib/queryKeys";

export interface BatchProxyImportModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported?: (result: BatchImportProxyResult) => void;
}

function formatBatchLineReason(
  t: ReturnType<typeof useTranslation>["t"],
  entry: ProxyBatchLineError
): string {
  return formatAppError(t, {
    code: entry.error.code,
    params: {
      line: String(entry.line_number),
      ...(entry.error.params ?? {}),
    },
  });
}

export function BatchProxyImportModal({
  open,
  onOpenChange,
  onImported,
}: BatchProxyImportModalProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const [rawText, setRawText] = React.useState("");
  const [result, setResult] = React.useState<BatchImportProxyResult | null>(
    null
  );
  const [submitError, setSubmitError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!open) return;
    setRawText("");
    setResult(null);
    setSubmitError(null);
  }, [open]);

  const importMutation = useMutation({
    mutationFn: (text: string) => api.batchImportProxies(text),
    onSuccess: (res) => {
      setResult(res);
      setSubmitError(null);
      if (res.imported.length > 0 && res.errors.length === 0) {
        setRawText("");
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      onImported?.(res);
    },
    onError: (err) => {
      setSubmitError(formatAppError(t, err));
    },
  });

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!rawText.trim() || importMutation.isPending) {
      return;
    }
    setSubmitError(null);
    importMutation.mutate(rawText);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-w-[560px]"
        closeLabel={t("common.close")}
        data-testid="batch-proxy-import-modal"
      >
        <DialogHeader>
          <DialogTitle>{t("proxies.batchModal.title")}</DialogTitle>
          <DialogDescription>{t("proxies.batchModal.hint")}</DialogDescription>
        </DialogHeader>

        <form
          onSubmit={handleSubmit}
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <DialogBody className="flex flex-col gap-3.5">
            <Textarea
              id="batch-proxy-import-input"
              aria-label={t("proxies.batchModal.title")}
              data-testid="batch-proxy-import-textarea"
              mono
              rows={7}
              spellCheck={false}
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              placeholder={t("proxies.batchModal.placeholder")}
            />

            {submitError && (
              <div
                role="alert"
                data-testid="batch-proxy-import-error"
                className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{submitError}</span>
              </div>
            )}

            {result && (
              <div
                data-testid="batch-proxy-import-result"
                className="flex flex-col gap-2.5"
              >
                {/* Summary bar */}
                <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle px-3 py-2">
                  <Badge
                    variant={result.imported.length > 0 ? "ok" : "neutral"}
                    mono
                    data-testid="batch-import-count"
                  >
                    {result.imported.length > 0 && (
                      <CheckCircle2 className="h-3 w-3 shrink-0" />
                    )}
                    <span>
                      {t("proxies.batchModal.summaryImported", {
                        count: result.imported.length,
                      })}
                    </span>
                  </Badge>

                  <Badge
                    variant="neutral"
                    mono
                    data-testid="batch-duplicates-count"
                  >
                    {t("proxies.batchModal.summaryDuplicates", {
                      count: result.duplicates,
                    })}
                  </Badge>

                  {result.errors.length > 0 && (
                    <Badge
                      variant="danger"
                      mono
                      data-testid="batch-errors-count"
                    >
                      <AlertCircle className="h-3 w-3 shrink-0" />
                      <span>
                        {t("proxies.batchModal.errorsTitle", {
                          count: result.errors.length,
                        })}
                      </span>
                    </Badge>
                  )}
                </div>

                {/* Scrollable per-line error table */}
                {result.errors.length > 0 && (
                  <div
                    data-testid="batch-import-errors-table"
                    className="max-h-48 overflow-y-auto rounded-[var(--radius-md)] border border-status-danger-border bg-bg-surface"
                  >
                    <table className="w-full table-fixed border-collapse text-left">
                      <tbody>
                        {result.errors.map((entry, idx) => (
                          <tr
                            key={`${entry.line_number}-${entry.error.code}-${idx}`}
                            className="align-top"
                          >
                            <td className="w-20 whitespace-nowrap bg-status-danger-bg/50 px-2.5 py-1.5 font-mono text-[11px] font-medium tabular-nums text-status-danger">
                              {t("proxies.batchModal.lineLabel", {
                                line: entry.line_number,
                              })}
                            </td>
                            <td className="px-2.5 py-1.5 text-[12px] leading-[1.6] text-text-primary [overflow-wrap:anywhere]">
                              {formatBatchLineReason(t, entry)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </DialogBody>

          <DialogFooter>
            <Button
              variant="secondary"
              size="sm"
              disabled={importMutation.isPending}
              onClick={() => onOpenChange(false)}
            >
              {result ? t("common.close") : t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              loading={importMutation.isPending}
              disabled={rawText.trim().length === 0 || importMutation.isPending}
            >
              {t("proxies.batchModal.importBtn")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
