import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { Copy, Download } from "lucide-react";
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
import type { ProxyNode } from "@/lib/api";
import { cn } from "@/lib/cn";
import { downloadBlobFile, writeClipboardText } from "@/lib/platform";
import { useUiStore } from "@/stores/uiStore";

export type ProxyExportFormat = "txt" | "json";

export interface ProxyExportDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  proxies: readonly ProxyNode[];
}

const EXPORT_FORMATS: readonly ProxyExportFormat[] = ["txt", "json"];

export function formatProxiesForExport(
  proxies: readonly ProxyNode[],
  format: ProxyExportFormat
): string {
  if (format === "json") {
    return JSON.stringify(
      proxies.map((proxy) => ({
        name: proxy.name || `${proxy.host}:${proxy.port}`,
        protocol: proxy.protocol,
        host: proxy.host,
        port: proxy.port,
        ...(proxy.username ? { username: proxy.username } : {}),
        health_status: proxy.health_status,
        last_latency_ms: proxy.last_latency_ms,
        last_country: proxy.last_country,
        last_city: proxy.last_city,
      })),
      null,
      2
    );
  }

  return proxies
    .map((proxy) => {
      const host =
        proxy.host.includes(":") && !proxy.host.startsWith("[")
          ? `[${proxy.host}]`
          : proxy.host;
      const auth = proxy.username
        ? `${encodeURIComponent(proxy.username)}@`
        : "";
      return `${proxy.protocol}://${auth}${host}:${proxy.port}`;
    })
    .join("\n");
}

export function ProxyExportDialog({
  open,
  onOpenChange,
  proxies,
}: ProxyExportDialogProps) {
  const { t } = useTranslation();
  const selectionPill = useSelectionPill();
  const pushToast = useUiStore((s) => s.pushToast);

  const [format, setFormat] = React.useState<ProxyExportFormat>("txt");

  React.useEffect(() => {
    if (open) {
      setFormat("txt");
    }
  }, [open]);

  const content = React.useMemo(
    () => formatProxiesForExport(proxies, format),
    [proxies, format]
  );

  const canExport = proxies.length > 0 && content.length > 0;

  const handleCopy = async () => {
    if (!canExport) return;
    const ok = await writeClipboardText(content);
    if (ok) {
      pushToast({
        message: t("common.copied"),
        tone: "success",
      });
    } else {
      pushToast({
        message: t("common.clipboardFailed"),
        tone: "danger",
      });
    }
  };

  const handleDownload = () => {
    if (!canExport) return;
    const mime =
      format === "json"
        ? "application/json;charset=utf-8"
        : "text/plain;charset=utf-8";
    const ok = downloadBlobFile(`onigiri-proxies.${format}`, content, mime);
    if (ok) {
      pushToast({
        message: t("proxies.exportDialog.downloadedToast", {
          count: proxies.length,
        }),
        tone: "success",
      });
    } else {
      pushToast({
        message: t("proxies.exportDialog.downloadFailedToast"),
        tone: "danger",
      });
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-w-[540px]"
        closeLabel={t("common.close")}
        data-testid="proxy-export-dialog"
      >
        <DialogHeader className="shrink-0">
          <DialogTitle>{t("proxies.exportDialog.title")}</DialogTitle>
          <DialogDescription>
            {t("proxies.exportDialog.description")}
          </DialogDescription>
        </DialogHeader>

        <DialogBody className="min-h-0 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div
              role="radiogroup"
              aria-label={t("proxies.exportDialog.formatLabel")}
              className="inline-flex cfm-segments"
            >
              {EXPORT_FORMATS.map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  role="radio"
                  aria-checked={format === fmt}
                  data-testid={`proxy-export-format-${fmt}`}
                  onClick={() => setFormat(fmt)}
                  className={cn(
                    "relative isolate",
                    "h-6 rounded-full px-3 text-[11.5px] font-medium transition-colors",
                    format === fmt
                      ? "text-text-primary"
                      : "text-text-secondary hover:text-text-primary"
                  )}
                >
                  {format === fmt && selectionPill}
                  {fmt.toUpperCase()}
                </button>
              ))}
            </div>
          </div>

          <pre
            data-testid="proxy-export-preview"
            className={cn(
              "h-60 overflow-auto rounded-[var(--radius-md)]",
              "border border-border-hairline bg-bg-surface-subtle/60 p-3",
              "font-mono text-[11px] leading-relaxed text-text-primary select-all"
            )}
          >
            {content || "—"}
          </pre>
        </DialogBody>

        <DialogFooter className="shrink-0">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => onOpenChange(false)}
          >
            {t("common.close")}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            data-testid="proxy-export-copy-btn"
            disabled={!canExport}
            onClick={() => void handleCopy()}
          >
            <Copy className="h-3.5 w-3.5" />
            {t("common.copy")}
          </Button>
          <Button
            variant="primary"
            size="sm"
            data-testid="proxy-export-download-btn"
            disabled={!canExport}
            onClick={handleDownload}
          >
            <Download className="h-3.5 w-3.5" />
            {t("proxies.exportDialog.downloadBtn")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
