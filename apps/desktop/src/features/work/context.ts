import { createContext, useContext } from "react";
import type { WorkItem } from "@/lib/api";

export type Section = "jobs" | "migration" | "snapshot" | "chat";
export interface WorkController {
  open: (section: Section) => void;
  submit: (items: WorkItem[], labels: string[]) => void;
}
export const WorkContext = createContext<WorkController | null>(null);
export const useWork = () => useContext(WorkContext);
