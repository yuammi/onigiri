import * as React from "react";

/**
 * Sets `data-fade-top` and `data-fade-bottom` on a scrollable element so the
 * `.cfm-scroll-fade` CSS mask feathers edges ONLY when that side has hidden overflow.
 */
export function useScrollFade<T extends HTMLElement = HTMLDivElement>() {
  const ref = React.useRef<T | null>(null);

  React.useEffect(() => {
    const el = ref.current;
    if (!el) return;

    const update = () => {
      const canScroll = el.scrollHeight - el.clientHeight > 2;
      const fadeTop = canScroll && el.scrollTop > 2;
      const fadeBottom =
        canScroll && el.scrollTop + el.clientHeight < el.scrollHeight - 2;
      el.dataset.fadeTop = fadeTop ? "true" : "false";
      el.dataset.fadeBottom = fadeBottom ? "true" : "false";
    };

    update();
    el.addEventListener("scroll", update, { passive: true });

    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(update);
      ro.observe(el);
      // Async data and filters can resize the page inside a fixed viewport.
      for (const child of el.children) ro.observe(child);
    }

    return () => {
      el.removeEventListener("scroll", update);
      ro?.disconnect();
    };
  }, []);

  return ref;
}
