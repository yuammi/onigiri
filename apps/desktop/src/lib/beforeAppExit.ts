/** Editors register while mounted; X / Alt+F4 / tray Quit consult them before showing choices. */
type BeforeAppExit = () => Promise<boolean>;
const guards = new Set<BeforeAppExit>();

export function registerBeforeAppExit(guard: BeforeAppExit): () => void {
  guards.add(guard);
  return () => { guards.delete(guard); };
}

/** False (including cancellation, save failure, or exception) cancels this close request. */
export async function mayExitApp(): Promise<boolean> {
  for (const guard of Array.from(guards)) {
    try {
      if (!(await guard())) return false;
    } catch {
      return false;
    }
  }
  return true;
}
