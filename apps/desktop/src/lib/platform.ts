import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { open, save } from "@tauri-apps/plugin-dialog";
import { openUrl, revealItemInDir } from "@tauri-apps/plugin-opener";

type TauriInternalsLike = {
  invoke?: (...args: unknown[]) => Promise<unknown>;
  transformCallback?: (...args: unknown[]) => number;
  metadata?: {
    currentWindow?: { label?: string };
    currentWebview?: { label?: string };
  };
};

function getTauriInternals(): TauriInternalsLike | undefined {
  if (typeof window === "undefined") {
    return undefined;
  }
  return (window as unknown as { __TAURI_INTERNALS__?: TauriInternalsLike })
    .__TAURI_INTERNALS__;
}

/** True in both real Tauri v2 desktop and Playwright __TAURI_INTERNALS__ shim. */
export function isTauriInvokeAvailable(): boolean {
  return typeof getTauriInternals()?.invoke === "function";
}

/**
 * True ONLY when full Tauri window metadata is present.
 * Guards `@tauri-apps/api/window` `getCurrentWindow()` against throwing in
 * minimal shims, plain Vite preview, or Vitest jsdom.
 */
export function hasTauriWindowMetadata(): boolean {
  const internals = getTauriInternals();
  return (
    typeof internals?.invoke === "function" &&
    typeof internals?.metadata?.currentWindow?.label === "string"
  );
}

/**
 * True ONLY when full Tauri webview metadata is present.
 * Guards `@tauri-apps/api/webview` `getCurrentWebview()` against throwing in
 * plain Vite preview, minimal shims, or Vitest jsdom.
 */
export function hasTauriWebviewMetadata(): boolean {
  const internals = getTauriInternals();
  return (
    typeof internals?.invoke === "function" &&
    typeof internals?.metadata?.currentWebview?.label === "string"
  );
}

export async function setCurrentWebviewZoom(
  scaleFactor: number
): Promise<boolean> {
  if (!hasTauriWebviewMetadata()) {
    return false;
  }

  try {
    await getCurrentWebview().setZoom(scaleFactor);
    return true;
  } catch {
    return false;
  }
}

/**
 * WRITE-ONLY clipboard helper (ACL grants `clipboard-manager:allow-write-text` only).
 * Uses a 3-tier fallback chain and never throws an unhandled error.
 */
export async function writeClipboardText(text: string): Promise<boolean> {
  if (isTauriInvokeAvailable()) {
    try {
      await writeText(text);
      return true;
    } catch {
      // Fall through to browser clipboard APIs.
    }
  }

  if (
    typeof navigator !== "undefined" &&
    typeof navigator.clipboard?.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to legacy textarea fallback.
    }
  }

  if (typeof document !== "undefined" && document.body) {
    try {
      const textarea = document.createElement("textarea");
      textarea.value = text;
      textarea.setAttribute("readonly", "");
      textarea.style.position = "fixed";
      textarea.style.top = "-9999px";
      textarea.style.left = "-9999px";
      textarea.style.opacity = "0";
      document.body.appendChild(textarea);
      textarea.focus();
      textarea.select();
      const ok =
        typeof document.execCommand === "function"
          ? document.execCommand("copy")
          : false;
      document.body.removeChild(textarea);
      if (ok) {
        return true;
      }
    } catch {
      // Ignore fallback error.
    }
  }

  return false;
}

/**
 * Triggers a browser blob file download using an ephemeral object URL and
 * defers revocation so slow webviews finish initiating the download.
 * Never throws; returns `false` when unavailable or on error.
 */
export function downloadBlobFile(
  filename: string,
  content: string,
  mime: string
): boolean {
  if (
    typeof document === "undefined" ||
    !document.body ||
    typeof URL === "undefined" ||
    typeof URL.createObjectURL !== "function"
  ) {
    return false;
  }

  let url: string | null = null;
  let link: HTMLAnchorElement | null = null;
  try {
    const blob = new Blob([content], { type: mime });
    url = URL.createObjectURL(blob);
    link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.style.display = "none";
    document.body.appendChild(link);
    link.click();
    return true;
  } catch {
    return false;
  } finally {
    if (link && link.parentNode) {
      link.parentNode.removeChild(link);
    }
    if (url !== null) {
      const toRevoke = url;
      setTimeout(() => {
        try {
          URL.revokeObjectURL(toRevoke);
        } catch {
          // Ignore revoke errors during teardown.
        }
      }, 1000);
    }
  }
}

export interface FileDialogFilter {
  name: string;
  extensions: string[];
}

export interface FileDialogOptions {
  title?: string;
  filters?: FileDialogFilter[];
  defaultPath?: string;
}

export async function pickOpenFile(
  options: FileDialogOptions = {}
): Promise<string | null> {
  if (!isTauriInvokeAvailable()) {
    return null;
  }

  try {
    const selected = await open({
      multiple: false,
      directory: false,
      title: options.title,
      filters: options.filters,
      defaultPath: options.defaultPath,
    });
    if (Array.isArray(selected)) {
      return typeof selected[0] === "string" ? selected[0] : null;
    }
    return typeof selected === "string" ? selected : null;
  } catch {
    return null;
  }
}

export async function pickDirectory(
  options: Omit<FileDialogOptions, "filters"> = {}
): Promise<string | null> {
  if (!isTauriInvokeAvailable()) {
    return null;
  }

  try {
    const selected = await open({
      multiple: false,
      directory: true,
      title: options.title,
      defaultPath: options.defaultPath,
    });
    if (Array.isArray(selected)) {
      return typeof selected[0] === "string" ? selected[0] : null;
    }
    return typeof selected === "string" ? selected : null;
  } catch {
    return null;
  }
}

export async function pickSaveFile(
  options: FileDialogOptions = {}
): Promise<string | null> {
  if (!isTauriInvokeAvailable()) {
    return null;
  }

  try {
    const selected = await save({
      title: options.title,
      filters: options.filters,
      defaultPath: options.defaultPath,
    });
    return typeof selected === "string" ? selected : null;
  } catch {
    return null;
  }
}

export async function openExternalUrl(url: string): Promise<boolean> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return false;
  }

  const normalized = parsed.toString();

  if (isTauriInvokeAvailable()) {
    try {
      await openUrl(normalized);
      return true;
    } catch {
      // Fall through to window.open.
    }
  }

  if (typeof window !== "undefined" && typeof window.open === "function") {
    try {
      window.open(normalized, "_blank", "noopener,noreferrer");
      return true;
    } catch {
      return false;
    }
  }

  return false;
}

export async function revealPathInFileManager(path: string): Promise<boolean> {
  if (!path || !isTauriInvokeAvailable()) {
    return false;
  }

  try {
    await revealItemInDir(path);
    return true;
  } catch {
    return false;
  }
}

export async function closeCurrentWindow(): Promise<void> {
  if (!hasTauriWindowMetadata()) {
    return;
  }

  try {
    await getCurrentWindow().close();
  } catch {
    // Ignore close errors if window is already tearing down.
  }
}

export async function minimizeCurrentWindow(): Promise<void> {
  if (!hasTauriWindowMetadata()) {
    return;
  }

  try {
    await getCurrentWindow().minimize();
  } catch {
    // Ignore minimize errors in non-desktop environments.
  }
}

export async function toggleMaximizeCurrentWindow(): Promise<boolean | null> {
  if (!hasTauriWindowMetadata()) {
    return null;
  }

  try {
    const win = getCurrentWindow();
    await win.toggleMaximize();
    return await win.isMaximized();
  } catch {
    return null;
  }
}

export async function isCurrentWindowMaximized(): Promise<boolean> {
  if (!hasTauriWindowMetadata()) {
    return false;
  }

  try {
    return await getCurrentWindow().isMaximized();
  } catch {
    return false;
  }
}

export function subscribeWindowResized(
  onResized: () => void
): () => void {
  if (!hasTauriWindowMetadata()) {
    return () => {};
  }

  let disposed = false;
  let unlistenFn: (() => void) | null = null;

  void getCurrentWindow()
    .onResized(() => {
      if (!disposed) {
        onResized();
      }
    })
    .then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlistenFn = fn;
      }
    })
    .catch(() => {
      // Ignore listener errors in restricted shims.
    });

  return () => {
    disposed = true;
    unlistenFn?.();
  };
}

export async function startDraggingCurrentWindow(): Promise<void> {
  if (!hasTauriWindowMetadata()) {
    return;
  }

  try {
    await getCurrentWindow().startDragging();
  } catch {
    // Ignore drag errors in non-desktop environments.
  }
}

export async function setCurrentWindowTheme(
  theme: "light" | "dark" | null
): Promise<void> {
  if (!hasTauriWindowMetadata()) {
    return;
  }

  try {
    await getCurrentWindow().setTheme(theme);
  } catch {
    // Ignore unsupported platform/permission errors cleanly.
  }
}
