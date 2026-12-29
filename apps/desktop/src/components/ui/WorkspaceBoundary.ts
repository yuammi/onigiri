import { createContext } from "react";

// Portals retain React context. Let Floating UI measure the actual work area
// at the current zoom instead of subtracting fixed title/footer heights.
export const WorkspaceBoundary = createContext<HTMLElement | undefined>(undefined);
