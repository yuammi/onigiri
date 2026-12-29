import { QueryClient, notifyManager } from "@tanstack/react-query";
import { queryKeys } from "./queryKeys";

/**
 * Shared TanStack Query client for the desktop renderer.
 *
 * All read queries invoke local SQLite / in-memory Tauri IPC commands (< 2ms),
 * so `staleTime` is `0` to guarantee fresh data whenever a view remounts (for
 * example after switching navigation views or external backend mutations),
 * while cached entries still render immediately without loading flicker.
 */
export function createAppQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
        staleTime: 0,
      },
      mutations: {
        retry: false,
      },
    },
  });
}

/**
 * Silently cancels any in-flight TOTP queries and purges all cached decrypted
 * TOTP entries from the TanStack Query cache.
 *
 * Uses `{ revert: false, silent: true }` so cancelling an in-flight refetch
 * never reverts decrypted data back onto `query.state` or notifies a still-
 * mounted `ProfilesView` observer (which would otherwise re-render before
 * `UnlockGate` mounts, rebuild `["profileTotp", ...]` in `QueryCache`, and
 * fire a spurious post-lock `get_profile_totp_codes` IPC).
 */
export function purgeDecryptedTotpCache(queryClient: QueryClient): void {
  notifyManager.batch(() => {
    void queryClient.cancelQueries(
      { queryKey: queryKeys.profileTotpAll },
      { revert: false, silent: true }
    );
    queryClient.removeQueries({ queryKey: queryKeys.profileTotpAll });
  });
}
