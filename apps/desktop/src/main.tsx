import * as React from "react";
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "flag-icons/css/flag-icons.min.css";
import { QueryClientProvider } from "@tanstack/react-query";
import { domMax, LazyMotion, MotionConfig } from "motion/react";
import { createRoot } from "react-dom/client";
import { TooltipProvider } from "@/components/ui";
import { createAppQueryClient } from "@/lib/queryClient";
import {
  applyThemeToDocument,
  getStoredTheme,
  getStoredThemePreset,
} from "@/lib/theme";
import { applyUiScale, getStoredUiScale } from "@/lib/uiScale";
import "./i18n";
import "./index.css";
import { App } from "./App";
import { RecoveryCenter } from "@/features/recovery/RecoveryCenter";

const recovery = new URLSearchParams(window.location.search).get("recovery");

// Apply persisted theme mode, palette preset & UI DPI scale before first render (CSP-clean).
applyThemeToDocument(getStoredTheme(), getStoredThemePreset());
void applyUiScale(getStoredUiScale());

const queryClient = createAppQueryClient();

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <React.StrictMode>
      <QueryClientProvider client={queryClient}>
        <MotionConfig reducedMotion="user">
          <LazyMotion features={domMax}>
            <TooltipProvider delayDuration={500} skipDelayDuration={400}>
              {recovery ? <RecoveryCenter startupFailed={recovery === "startup"} /> : <App />}
            </TooltipProvider>
          </LazyMotion>
        </MotionConfig>
      </QueryClientProvider>
    </React.StrictMode>
  );
}
