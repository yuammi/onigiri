import { createContext, useEffect, useRef, useState, type ReactNode } from "react";

// Only the cells that read this context update each second. The workspace and
// its menus remain the same React children until profile data actually changes.
export const TotpElapsed = createContext(0);

export function TotpClock({ updatedAt, expiresIn, refresh, children }: {
  updatedAt: number;
  expiresIn: number | null;
  refresh: (options: { cancelRefetch: boolean }) => void;
  children: ReactNode;
}) {
  const [now, setNow] = useState(Date.now);
  const requested = useRef(0);
  useEffect(() => {
    if (!updatedAt || expiresIn === null) return;
    let timer: ReturnType<typeof setTimeout>;
    function tick() {
      clearTimeout(timer);
      if (document.hidden) return;
      const time = Date.now();
      setNow(time);
      const age = Math.max(0, time - updatedAt);
      if (expiresIn !== null && age >= expiresIn * 1000) {
        if (requested.current !== updatedAt) {
          requested.current = updatedAt;
          refresh({ cancelRefetch: false });
        }
        return;
      }
      timer = setTimeout(tick, 1000 - age % 1000);
    }
    tick();
    document.addEventListener("visibilitychange", tick);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [updatedAt, expiresIn, refresh]);

  const elapsed = updatedAt ? Math.max(0, Math.floor((now - updatedAt) / 1000)) : 0;
  return <TotpElapsed.Provider value={elapsed}>{children}</TotpElapsed.Provider>;
}
