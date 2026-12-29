import * as React from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, Eye, EyeOff } from "lucide-react";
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import {
  api,
  CfmAppError,
  type ProxyNode,
  type ProxyProtocol,
  type UpsertProxyRequest,
} from "@/lib/api";
import { formatAppError } from "@/lib/errors";
import { parseProxyPaste } from "@/lib/proxyPaste";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface ProxyFormModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  proxy?: ProxyNode | null;
  onSaved?: (proxy: ProxyNode) => void;
}

const PROTOCOLS: readonly { value: ProxyProtocol; label: string }[] = [
  { value: "http", label: "HTTP" },
  { value: "https", label: "HTTPS" },
  { value: "socks5", label: "SOCKS5" },
];

interface FieldErrors {
  host?: boolean;
  port?: boolean;
  username?: boolean;
}

export function ProxyFormModal({
  open,
  onOpenChange,
  proxy = null,
  onSaved,
}: ProxyFormModalProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const isEdit = Boolean(proxy);

  const [name, setName] = React.useState("");
  const [protocol, setProtocol] = React.useState<ProxyProtocol>("http");
  const [host, setHost] = React.useState("");
  const [port, setPort] = React.useState("");
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [clearPassword, setClearPassword] = React.useState(false);
  const [showPassword, setShowPassword] = React.useState(false);
  const [formError, setFormError] = React.useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = React.useState<FieldErrors>({});

  React.useEffect(() => {
    if (!open) return;
    setName(proxy?.name ?? "");
    setProtocol(proxy?.protocol ?? "http");
    setHost(proxy?.host ?? "");
    setPort(proxy ? String(proxy.port) : "");
    setUsername(proxy?.username ?? "");
    setPassword("");
    setClearPassword(false);
    setShowPassword(false);
    setFormError(null);
    setFieldErrors({});
  }, [open, proxy]);

  const upsertMutation = useMutation({
    mutationFn: (req: UpsertProxyRequest) => api.upsertProxy(req),
    onSuccess: (saved) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.proxyUsage(saved.id),
      });
      pushToast({ message: t("proxies.savedToast"), tone: "success" });
      onSaved?.(saved);
      onOpenChange(false);
    },
    onError: (err) => {
      setFormError(formatAppError(t, err));
    },
  });

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(null);

    const trimmedHost = host.trim();
    const trimmedPort = port.trim();
    const trimmedName = name.trim();
    const trimmedUsername = username.trim();

    if (!trimmedHost) {
      setFieldErrors({ host: true });
      setFormError(
        formatAppError(
          t,
          new CfmAppError("VALIDATION_FAILED", {
            field: t("proxies.form.host"),
            reason: "required",
          })
        )
      );
      return;
    }

    if (!/^\d+$/.test(trimmedPort)) {
      setFieldErrors({ port: true });
      setFormError(
        formatAppError(
          t,
          new CfmAppError("VALIDATION_FAILED", {
            field: t("proxies.form.port"),
            reason: "1-65535",
          })
        )
      );
      return;
    }

    const parsedPort = Number.parseInt(trimmedPort, 10);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setFieldErrors({ port: true });
      setFormError(
        formatAppError(
          t,
          new CfmAppError("VALIDATION_FAILED", {
            field: t("proxies.form.port"),
            reason: "1-65535",
          })
        )
      );
      return;
    }

    if (
      (protocol === "http" || protocol === "https") &&
      trimmedUsername.includes(":")
    ) {
      setFieldErrors({ username: true });
      setFormError(
        formatAppError(
          t,
          new CfmAppError("VALIDATION_FAILED", {
            field: t("proxies.form.username"),
            reason: "invalid_credentials",
          })
        )
      );
      return;
    }

    setFieldErrors({});

    const req: UpsertProxyRequest = {
      protocol,
      host: trimmedHost,
      port: parsedPort,
    };

    if (isEdit && proxy) {
      req.id = proxy.id;
      if (trimmedName.length > 0) {
        req.name = trimmedName;
      } else if (proxy.name.trim().length > 0) {
        const fallbackHost =
          trimmedHost.includes(":") && !trimmedHost.startsWith("[")
            ? `[${trimmedHost}]`
            : trimmedHost;
        req.name = `${fallbackHost}:${parsedPort}`;
      }

      // Tri-state username patch: omit when unchanged, send null ONLY when intentionally cleared.
      const prevUsername = proxy.username ?? "";
      if (trimmedUsername !== prevUsername) {
        req.username = trimmedUsername.length > 0 ? trimmedUsername : null;
      }

      // Tri-state password patch: send clear_password when checked, or password only if non-empty.
      if (clearPassword && proxy.has_password) {
        req.clear_password = true;
      } else if (password.length > 0) {
        req.password = password;
      }
    } else {
      if (trimmedName.length > 0) {
        req.name = trimmedName;
      }
      if (trimmedUsername.length > 0) {
        req.username = trimmedUsername;
      }
      if (password.length > 0) {
        req.password = password;
      }
    }

    upsertMutation.mutate(req);
  };

  const handleHostPaste = (event: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = event.clipboardData?.getData("text/plain") ?? "";
    if (!pasted) return;
    const parsed = parseProxyPaste(pasted, protocol);
    if (!parsed) return;

    event.preventDefault();
    if (parsed.protocol !== undefined) {
      setProtocol(parsed.protocol);
    }
    setHost(parsed.host);
    setPort(String(parsed.port));
    if (parsed.username !== undefined) {
      setUsername(parsed.username);
    }
    if (parsed.password !== undefined) {
      setPassword(parsed.password);
      setClearPassword(false);
    }
    setFieldErrors({});
    setFormError(null);
    pushToast({ message: t("proxies.form.smartPasteToast"), tone: "success" });
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        aria-describedby={undefined}
        className="max-w-[460px]"
        closeLabel={t("common.close")}
        data-testid="proxy-form-modal"
      >
        <DialogHeader className="shrink-0">
          <DialogTitle>
            {isEdit ? t("proxies.editProxy") : t("proxies.addProxy")}
          </DialogTitle>
        </DialogHeader>

        <form
          onSubmit={handleSubmit}
          noValidate
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <DialogBody className="flex min-h-0 flex-col gap-3.5">
            {formError && (
              <div
                role="alert"
                data-testid="proxy-form-error"
                className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{formError}</span>
              </div>
            )}

            {/* Display Name (Optional) */}
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <label
                  htmlFor="proxy-form-name"
                  className="text-[12px] font-medium text-text-primary"
                >
                  {t("proxies.form.name")}
                </label>
                <span className="text-[11px] text-text-muted">
                  {t("common.optional")}
                </span>
              </div>
              <Input
                id="proxy-form-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("proxies.form.namePlaceholder")}
                autoComplete="off"
              />
            </div>

            {/* Protocol / Host / Port */}
            <div className="flex flex-col gap-1.5">
              <div className="grid grid-cols-12 gap-2.5">
                <div className="col-span-4 flex flex-col gap-1.5">
                  <label
                    htmlFor="proxy-form-protocol"
                    className="text-[12px] font-medium text-text-primary"
                  >
                    {t("proxies.form.protocol")}
                  </label>
                  <Select
                    value={protocol}
                    onValueChange={(value) => {
                      setProtocol(value as ProxyProtocol);
                      if (fieldErrors.username) {
                        setFieldErrors((prev) => ({ ...prev, username: false }));
                      }
                    }}
                  >
                    <SelectTrigger
                      id="proxy-form-protocol"
                      aria-label={t("proxies.form.protocol")}
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {PROTOCOLS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="col-span-5 flex flex-col gap-1.5">
                  <label
                    htmlFor="proxy-form-host"
                    className="text-[12px] font-medium text-text-primary"
                  >
                    {t("proxies.form.host")}
                  </label>
                  <Input
                    id="proxy-form-host"
                    mono
                    required
                    error={Boolean(fieldErrors.host)}
                    aria-describedby="proxy-form-host-hint"
                    value={host}
                    onPaste={handleHostPaste}
                    onChange={(e) => {
                      setHost(e.target.value);
                      if (fieldErrors.host) {
                        setFieldErrors((prev) => ({ ...prev, host: false }));
                      }
                    }}
                    placeholder={t("proxies.form.hostPlaceholder")}
                    autoComplete="off"
                    spellCheck={false}
                  />
                </div>

                <div className="col-span-3 flex flex-col gap-1.5">
                  <label
                    htmlFor="proxy-form-port"
                    className="text-[12px] font-medium text-text-primary"
                  >
                    {t("proxies.form.port")}
                  </label>
                  <Input
                    id="proxy-form-port"
                    type="text"
                    inputMode="numeric"
                    mono
                    required
                    error={Boolean(fieldErrors.port)}
                    value={port}
                    onChange={(e) => {
                      setPort(e.target.value);
                      if (fieldErrors.port) {
                        setFieldErrors((prev) => ({ ...prev, port: false }));
                      }
                    }}
                    placeholder="1080"
                    autoComplete="off"
                  />
                </div>
              </div>
              <p
                id="proxy-form-host-hint"
                className="text-[11px] leading-[1.6] text-text-muted"
              >
                {t("proxies.form.smartPasteHint")}
              </p>
            </div>

            {/* Username & Password */}
            <div className="grid grid-cols-2 gap-2.5">
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="proxy-form-username"
                  className="text-[12px] font-medium text-text-primary"
                >
                  {t("proxies.form.username")}
                </label>
                <Input
                  id="proxy-form-username"
                  error={Boolean(fieldErrors.username)}
                  value={username}
                  onChange={(e) => {
                    setUsername(e.target.value);
                    if (fieldErrors.username) {
                      setFieldErrors((prev) => ({ ...prev, username: false }));
                    }
                  }}
                  placeholder={t("proxies.form.usernamePlaceholder")}
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="proxy-form-password"
                  className="text-[12px] font-medium text-text-primary"
                >
                  {t("proxies.form.password")}
                </label>
                <div className="relative">
                  <Input
                    id="proxy-form-password"
                    type={showPassword ? "text" : "password"}
                    disabled={clearPassword}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={t("proxies.form.passwordPlaceholder")}
                    autoComplete="new-password"
                    className="pr-8"
                  />
                  <button
                    type="button"
                    disabled={clearPassword}
                    aria-label={
                      showPassword
                        ? t("common.hidePassword")
                        : t("common.showPassword")
                    }
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="absolute right-1.5 top-1/2 -translate-y-1/2 inline-flex h-6 w-6 items-center justify-center rounded-[var(--radius-sm)] text-text-muted hover:bg-bg-surface-hover hover:text-text-primary disabled:pointer-events-none disabled:opacity-40"
                  >
                    {showPassword ? (
                      <EyeOff className="h-3.5 w-3.5" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
              </div>
            </div>

            {isEdit && proxy?.has_password && (
              <div className="flex flex-col gap-1.5 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle px-3 py-2">
                <p className="text-[11px] leading-[1.6] text-text-secondary">
                  {t("proxies.form.passwordKeptHint")}
                </p>
                <label className="inline-flex items-center gap-2 text-[12px] text-text-primary select-none cursor-pointer">
                  <input
                    type="checkbox"
                    checked={clearPassword}
                    onChange={(e) => {
                      const checked = e.target.checked;
                      setClearPassword(checked);
                      if (checked) {
                        setPassword("");
                        setShowPassword(false);
                      }
                    }}
                    className="h-3.5 w-3.5 rounded-[var(--radius-sm)] border border-border-strong accent-[var(--accent)]"
                  />
                  <span>{t("proxies.form.clearPassword")}</span>
                </label>
              </div>
            )}
          </DialogBody>

          <DialogFooter className="shrink-0">
            <Button
              variant="secondary"
              size="sm"
              disabled={upsertMutation.isPending}
              onClick={() => onOpenChange(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              loading={upsertMutation.isPending}
            >
              {upsertMutation.isPending ? t("common.saving") : t("common.save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
