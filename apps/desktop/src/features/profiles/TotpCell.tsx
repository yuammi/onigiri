import { TotpElapsed } from "./TotpClock";
import * as React from "react";
import { Check, Lock } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { AccountTotpEntry } from "@/lib/api";
import { cn } from "@/lib/cn";
import { writeClipboardText } from "@/lib/platform";
import {
  computeRingProgress,
  formatTotpCode,
  isTotpExpiringSoon,
} from "@/lib/totp";
import { useUiStore } from "@/stores/uiStore";

export interface TotpCellProps {
  hasTotp: boolean;
  vaultUnlocked: boolean;
  entry: AccountTotpEntry | null | undefined;
}

const RING_RADIUS = 5.5;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

export function TotpCell({
  hasTotp,
  vaultUnlocked,
  entry,
}: TotpCellProps) {
  const { t } = useTranslation();
  if (!hasTotp) {
    return (
      <span className="select-none text-[12px] text-text-muted" aria-label={t("common.none")}>
        —
      </span>
    );
  }
  return <Countdown vaultUnlocked={vaultUnlocked} entry={entry} />;
}

function Countdown({ vaultUnlocked, entry }: Omit<TotpCellProps, "hasTotp">) {
  const elapsed = React.useContext(TotpElapsed);
  const { t } = useTranslation();
  const pushToast = useUiStore((s) => s.pushToast);
  const [justCopied, setJustCopied] = React.useState(false);
  const timerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  React.useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
      }
    };
  }, []);

  if (!vaultUnlocked) {
    return (
      <span
        className="inline-flex items-center gap-1 select-none text-[12px] text-text-muted"
        title={t("profiles.totpUnavailable")}
      >
        <Lock className="h-3 w-3 shrink-0" />
        <span>—</span>
      </span>
    );
  }

  if (!entry) {
    return (
      <span className="font-mono text-[12px] tabular-nums text-text-muted">
        ••• •••
      </span>
    );
  }

  const rawCode = entry.code.replace(/\s+/g, "");
  const formatted = formatTotpCode(rawCode);
  const period = entry.period > 0 ? entry.period : 30;
  const secondsLeft = Math.max(0, Math.min(period, entry.remaining_seconds - elapsed));
  const progress = computeRingProgress(secondsLeft, period);
  const dashOffset = RING_CIRCUMFERENCE * (1 - progress);
  const expiringSoon = isTotpExpiringSoon(secondsLeft);

  const handleCopy = async (e: React.MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation();
    await writeClipboardText(rawCode);
    pushToast({
      message: t("common.copied"),
      tone: "success",
      durationMs: 1800,
    });
    setJustCopied(true);
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
    }
    timerRef.current = setTimeout(() => {
      setJustCopied(false);
      timerRef.current = null;
    }, 1000);
  };

  return (
    <button
      type="button"
      data-testid="totp-copy-button"
      onClick={(e) => {
        void handleCopy(e);
      }}
      aria-label={t("profiles.totpCopyAria", {
        code: formatted,
        seconds: secondsLeft,
      })}
      title={t("profiles.totpCopyAria", {
        code: formatted,
        seconds: secondsLeft,
      })}
      className={cn(
        "cfm-press group inline-flex max-w-full flex-col items-start overflow-hidden rounded-[var(--radius-sm)] bg-[var(--tint-subtle)] px-2 py-1 text-left transition-colors",
        "hover:bg-[var(--tint-hover)] active:bg-[var(--tint-active)]"
      )}
    >
      <span className="inline-flex max-w-full items-center gap-1 font-mono text-[11.5px] font-medium leading-4 tracking-[0.02em] tabular-nums text-text-primary">
        <span className="truncate">{formatted}</span>
        {justCopied && (
          <Check
            className="h-3 w-3 shrink-0 text-status-ok"
            aria-hidden="true"
          />
        )}
      </span>{" "}
      <span className="inline-flex items-center gap-1 text-[10.5px] leading-[15px]">
        <svg
          width="13"
          height="13"
          viewBox="0 0 16 16"
          aria-hidden="true"
          className="h-[13px] w-[13px] shrink-0"
        >
          <circle
            cx="8"
            cy="8"
            r={RING_RADIUS}
            fill="none"
            stroke="var(--tint-active)"
            strokeWidth="1.9"
          />
          <circle
            cx="8"
            cy="8"
            r={RING_RADIUS}
            fill="none"
            stroke={expiringSoon ? "var(--status-warn)" : "var(--accent)"}
            strokeWidth="1.9"
            strokeLinecap="round"
            strokeDasharray={RING_CIRCUMFERENCE}
            strokeDashoffset={dashOffset}
            transform="rotate(-90 8 8)"
          />
        </svg>
        <span
          className={cn(
            "tabular-nums",
            expiringSoon
              ? "font-medium text-status-warn"
              : "text-text-muted group-hover:text-text-secondary"
          )}
        >
          {secondsLeft}s
        </span>
      </span>
    </button>
  );
}
