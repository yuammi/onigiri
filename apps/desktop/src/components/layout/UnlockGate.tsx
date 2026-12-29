import * as React from "react";
import { Eye, EyeOff } from "lucide-react";
import { useTranslation } from "react-i18next";
import brandIconDarkUrl from "@/assets/brand-icon-dark.png";
import brandIconLightUrl from "@/assets/brand-icon.png";
import { Button, Input } from "@/components/ui";
import { api, type BrandConfig, type VaultStatus } from "@/lib/api";
import { DEFAULT_BRAND } from "@/lib/brand";
import { formatAppError } from "@/lib/errors";
import { useUiStore } from "@/stores/uiStore";
import { WindowTitleBar } from "./WindowTitleBar";

export interface UnlockGateProps {
  brand?: BrandConfig;
  onUnlocked?: (status: VaultStatus) => void;
}

export function UnlockGate({
  brand = DEFAULT_BRAND,
  onUnlocked,
}: UnlockGateProps) {
  const { t } = useTranslation();
  const pushToast = useUiStore((s) => s.pushToast);

  const [password, setPassword] = React.useState("");
  const [showPassword, setShowPassword] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [errorMessage, setErrorMessage] = React.useState<string | null>(null);
  const inputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password || submitting) {
      return;
    }

    setSubmitting(true);
    setErrorMessage(null);
    try {
      const status = await api.unlockVault(password);
      setPassword("");
      pushToast({ message: t("vault.unlockedToast"), tone: "success" });
      onUnlocked?.(status);
    } catch (err) {
      setErrorMessage(formatAppError(t, err));
      inputRef.current?.focus();
      inputRef.current?.select();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="unlock-gate-title"
      data-testid="unlock-gate"
      className="fixed inset-0 z-50 flex flex-col bg-bg-canvas"
    >
      <WindowTitleBar
        brand={brand}
        showNavigation={false}
        showCommandTrigger={false}
      />
      <div className="flex min-h-0 flex-1 flex-col items-center overflow-y-auto p-6">
        <div className="cfm-material my-auto w-full shrink-0 max-w-[368px] rounded-[var(--radius-card)] border border-border-hairline p-7 shadow-popover">
          <div className="mb-6 flex flex-col items-center text-center">
            <img
              src={brandIconLightUrl}
              alt=""
              aria-hidden="true"
              draggable={false}
              className="mb-3.5 h-12 w-12 rounded-[var(--radius-popover)] object-contain [filter:drop-shadow(0_6px_14px_rgba(0,0,0,0.14))] dark:hidden"
            />
            <img
              src={brandIconDarkUrl}
              alt=""
              aria-hidden="true"
              draggable={false}
              className="mb-3.5 hidden h-12 w-12 rounded-[var(--radius-popover)] object-contain [filter:drop-shadow(0_8px_18px_rgba(0,0,0,0.42))] dark:block"
            />
            <div className="text-[10.5px] font-medium uppercase tracking-[0.12em] text-text-muted">
              {brand.app_name}
            </div>
            <h1
              id="unlock-gate-title"
              className="mt-1.5 text-[17px] font-semibold tracking-[-0.015em] text-text-primary"
            >
              {t("vault.unlockTitle")}
            </h1>
            <p className="mt-1 text-[12px] leading-relaxed text-text-secondary">
              {t("vault.unlockSubtitle")}
            </p>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
            <div className="relative">
              <Input
                ref={inputRef}
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (errorMessage) setErrorMessage(null);
                }}
                placeholder={t("vault.passwordPlaceholder")}
                error={errorMessage !== null}
                className="pr-9"
                aria-label={t("vault.passwordPlaceholder")}
              />
              <button
                type="button"
                aria-label={
                  showPassword
                    ? t("common.hidePassword")
                    : t("common.showPassword")
                }
                onClick={() => setShowPassword((prev) => !prev)}
                className="absolute right-2 top-1/2 -translate-y-1/2 inline-flex h-6 w-6 items-center justify-center rounded-[var(--radius-sm)] text-text-muted hover:bg-bg-surface-hover hover:text-text-primary transition-colors"
              >
                {showPassword ? (
                  <EyeOff className="h-3.5 w-3.5" />
                ) : (
                  <Eye className="h-3.5 w-3.5" />
                )}
              </button>
            </div>

            {errorMessage && (
              <div
                role="alert"
                className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger"
              >
                {errorMessage}
              </div>
            )}

            <Button
              type="submit"
              variant="primary"
              size="md"
              className="w-full"
              disabled={!password}
              loading={submitting}
            >
              {submitting ? t("vault.unlocking") : t("vault.unlockBtn")}
            </Button>
          </form>
        </div>
      </div>
    </div>
  );
}
