import { useContext, useLayoutEffect, type RefObject } from "react";
import { WorkspaceBoundary } from "@/components/ui/WorkspaceBoundary";

interface Position {
  view: string;
  id?: string;
  offset: number;
  top: number;
}

// The shell survives navigation. Keep only the last view in memory, never
// persist a search term or a profile ID after its workspace is gone.
const positions = new WeakMap<HTMLElement, Position>();

export function useProfilePosition(ref: RefObject<HTMLDivElement | null>, view: string, ready: boolean) {
  const workspace = useContext(WorkspaceBoundary);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!workspace || !el || !ready) return;
    const saved = positions.get(workspace);
    positions.delete(workspace);
    if (saved?.view === view && saved.top > 0) {
      const row = saved.id && el.querySelector<HTMLElement>(`[data-profile-id="${CSS.escape(saved.id)}"]`);
      const area = el.getBoundingClientRect();
      const zoom = area.width / el.offsetWidth || 1;
      el.scrollTop = row
        ? el.scrollTop + (row.getBoundingClientRect().top - area.top) / zoom - saved.offset
        : saved.top;
    } else {
      el.scrollTop = 0;
    }

    // Snapshot once before React removes the page. No scroll listener or
    // measurement on each animation frame, even for a long list.
    return () => {
      const top = el.scrollTop;
      if (!top) return;
      const area = el.getBoundingClientRect();
      const zoom = area.width / el.offsetWidth || 1;
      // Both CSS grid and table order rows monotonically. Locate the first
      // visible row without measuring every preceding card on a deep return.
      const rows = el.querySelectorAll<HTMLElement>("[data-profile-id]");
      let start = 0;
      let end = rows.length;
      while (start < end) {
        const middle = Math.floor((start + end) / 2);
        if (rows[middle].getBoundingClientRect().bottom <= area.top) start = middle + 1;
        else end = middle;
      }
      const row = rows[start];
      const offset = row ? (row.getBoundingClientRect().top - area.top) / zoom : 0;
      positions.set(workspace, { view, top, id: row?.dataset.profileId, offset });
    };
  }, [ref, workspace, view, ready]);
}
