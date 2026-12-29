import { listen } from "@tauri-apps/api/event";
import type {
  AppCloseRequested,
  HumanTakeoverUpdated,
  KernelDownloadProgress,
  KernelUaSynced,
  ProfileStatusChanged,
  ProxyCheckProgress,
  VaultStatusChanged,
} from "./bindings";

export const CFM_EVENTS = {
  PROFILE_STATUS_CHANGED: "onigiri://profile-status-changed",
  KERNEL_DOWNLOAD_PROGRESS: "onigiri://kernel-download-progress",
  PROXY_CHECK_PROGRESS: "onigiri://proxy-check-progress",
  VAULT_STATUS_CHANGED: "onigiri://vault-status-changed",
  KERNEL_UA_SYNCED: "onigiri://kernel-ua-synced",
  APP_CLOSE_REQUESTED: "onigiri://app-close-requested",
  HUMAN_TAKEOVER_UPDATED: "onigiri://human-takeover-updated",
} as const;

export interface CfmEventPayloadMap {
  "onigiri://profile-status-changed": ProfileStatusChanged;
  "onigiri://kernel-download-progress": KernelDownloadProgress;
  "onigiri://proxy-check-progress": ProxyCheckProgress;
  "onigiri://vault-status-changed": VaultStatusChanged;
  "onigiri://kernel-ua-synced": KernelUaSynced;
  "onigiri://app-close-requested": AppCloseRequested;
  "onigiri://human-takeover-updated": HumanTakeoverUpdated;
}

export type CfmEventChannel = keyof CfmEventPayloadMap;

export type CfmEventHandlers = Partial<{
  [K in CfmEventChannel]: (payload: CfmEventPayloadMap[K]) => void;
}>;

export function hasTauriEventBridge(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  const internals = (
    window as unknown as { __TAURI_INTERNALS__?: Record<string, unknown> }
  ).__TAURI_INTERNALS__;
  return (
    typeof internals?.invoke === "function" &&
    typeof internals?.transformCallback === "function"
  );
}

export async function listenCfmEvent<K extends CfmEventChannel>(
  channel: K,
  handler: (payload: CfmEventPayloadMap[K]) => void
): Promise<() => void> {
  if (!hasTauriEventBridge()) {
    return () => {};
  }

  try {
    const rawUnlisten = await listen<CfmEventPayloadMap[K]>(channel, (ev) => {
      handler(ev.payload);
    });
    return () => {
      try {
        const result: unknown = rawUnlisten();
        if (
          result !== null &&
          typeof result === "object" &&
          "catch" in result &&
          typeof (result as Promise<unknown>).catch === "function"
        ) {
          void (result as Promise<unknown>).catch(() => {
            // Ignore async teardown errors when window/bridge is already closed
            // or when running under a minimal __TAURI_INTERNALS__ shim.
          });
        }
      } catch {
        // Ignore teardown errors when window/bridge is already closed.
      }
    };
  } catch {
    return () => {};
  }
}

/**
 * React 19 StrictMode-safe synchronous subscription helper for `useEffect`.
 * Ensures rapid mount/unmount cycles never leak duplicate Tauri listeners.
 */
export function subscribeCfmEvent<K extends CfmEventChannel>(
  channel: K,
  handler: (payload: CfmEventPayloadMap[K]) => void
): () => void {
  let disposed = false;
  let unlisten: (() => void) | null = null;

  void listenCfmEvent(channel, (payload) => {
    if (!disposed) {
      handler(payload);
    }
  }).then((fn) => {
    if (disposed) {
      try {
        fn();
      } catch {
        // Ignore teardown errors.
      }
    } else {
      unlisten = fn;
    }
  });

  return () => {
    disposed = true;
    if (unlisten) {
      const fn = unlisten;
      unlisten = null;
      try {
        fn();
      } catch {
        // Ignore teardown errors.
      }
    }
  };
}

export function subscribeAllAppEvents(handlers: CfmEventHandlers): () => void {
  const cleanups: Array<() => void> = [];

  const register = <K extends CfmEventChannel>(channel: K) => {
    const handler = handlers[channel];
    if (handler) {
      cleanups.push(subscribeCfmEvent(channel, handler));
    }
  };

  register(CFM_EVENTS.PROFILE_STATUS_CHANGED);
  register(CFM_EVENTS.KERNEL_DOWNLOAD_PROGRESS);
  register(CFM_EVENTS.PROXY_CHECK_PROGRESS);
  register(CFM_EVENTS.VAULT_STATUS_CHANGED);
  register(CFM_EVENTS.KERNEL_UA_SYNCED);
  register(CFM_EVENTS.APP_CLOSE_REQUESTED);
  register(CFM_EVENTS.HUMAN_TAKEOVER_UPDATED);

  return () => {
    for (const cleanup of cleanups) {
      cleanup();
    }
  };
}
