import { useEffect, useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";

/** Defer the visual interruption, never the action lock or the actual result. */
export function useSlowAction(active: boolean, minimumMs = 0) {
  const [visible, setVisible] = useState(false);
  const until = useRef(0);
  useEffect(() => {
    if (active === visible) return;
    const timer = setTimeout(() => {
      if (active) until.current = performance.now() + minimumMs;
      setVisible(active);
    }, active ? 300 : Math.max(0, until.current - performance.now()));
    return () => clearTimeout(timer);
  }, [active, visible, minimumMs]);
  return visible && (active || minimumMs > 0);
}

export function LoadingStatus({ label }: { label?: string }) {
  const { t } = useTranslation();
  const visible = useSlowAction(true);
  return (
    <div role="status" className="flex flex-1 items-center justify-center gap-2 py-10 text-[12.5px] text-text-secondary">
      {visible && <>
        <Loader2 aria-hidden className="size-4 motion-safe:animate-spin" />
        {label ?? t("common.loading")}
      </>}
    </div>
  );
}
