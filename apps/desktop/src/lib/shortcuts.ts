/**
 * Single source of truth for desktop keyboard shortcuts.
 * Both event matching and UI keycap display derive from this registry.
 */

export type ShortcutGroup = "navigation" | "profiles" | "actions" | "view";

export type ShortcutId =
  | "openPalette"
  | "openShortcuts"
  | "newProfile"
  | "importProfile"
  | "stopAllRunning"
  | "focusSearch"
  | "goProfiles"
  | "goProxies"
  | "goExtensions"
  | "goTrash"
  | "goSettings"
  | "zoomIn"
  | "zoomOut"
  | "zoomReset"
  | "rowToggleRun"
  | "rowRename"
  | "rowTrash"
  | "clearSelection";

export interface ShortcutDef {
  id: ShortcutId;
  labelKey: string;
  group: ShortcutGroup;
  key: string;
  aliases?: readonly string[];
  codes?: readonly string[];
  mod?: boolean;
  shift?: boolean;
  alt?: boolean;
  anyShift?: boolean;
  /** True for global window shortcuts; false for contextual card/row hints. */
  global: boolean;
}

export const SHORTCUTS: readonly ShortcutDef[] = [
  // Actions
  {
    id: "openPalette",
    labelKey: "shortcuts.items.openPalette",
    group: "actions",
    key: "k",
    mod: true,
    global: true,
  },
  {
    id: "openShortcuts",
    labelKey: "shortcuts.items.openShortcuts",
    group: "actions",
    key: "/",
    aliases: ["?"],
    mod: true,
    anyShift: true,
    global: true,
  },
  {
    id: "newProfile",
    labelKey: "shortcuts.items.newProfile",
    group: "profiles",
    key: "n",
    mod: true,
    global: true,
  },
  {
    id: "importProfile",
    labelKey: "shortcuts.items.importProfile",
    group: "profiles",
    key: "o",
    mod: true,
    global: true,
  },
  {
    id: "stopAllRunning",
    labelKey: "shortcuts.items.stopAllRunning",
    group: "profiles",
    key: "s",
    mod: true,
    shift: true,
    global: true,
  },
  {
    id: "focusSearch",
    labelKey: "shortcuts.items.focusSearch",
    group: "profiles",
    key: "/",
    anyShift: true,
    global: true,
  },
  // Contextual profile controls (displayed in menus & shortcuts sheet)
  {
    id: "rowToggleRun",
    labelKey: "shortcuts.items.rowToggleRun",
    group: "profiles",
    key: "Enter",
    mod: true,
    global: false,
  },
  {
    id: "rowRename",
    labelKey: "shortcuts.items.rowRename",
    group: "profiles",
    key: "F2",
    global: false,
  },
  {
    id: "rowTrash",
    labelKey: "shortcuts.items.rowTrash",
    group: "profiles",
    key: "Backspace",
    global: false,
  },
  {
    id: "clearSelection",
    labelKey: "shortcuts.items.clearSelection",
    group: "profiles",
    key: "Escape",
    global: false,
  },
  // Navigation
  {
    id: "goProfiles",
    labelKey: "shortcuts.items.goProfiles",
    group: "navigation",
    key: "1",
    mod: true,
    global: true,
  },
  {
    id: "goProxies",
    labelKey: "shortcuts.items.goProxies",
    group: "navigation",
    key: "2",
    mod: true,
    global: true,
  },
  {
    id: "goExtensions",
    labelKey: "shortcuts.items.goExtensions",
    group: "navigation",
    key: "3",
    mod: true,
    global: true,
  },
  {
    id: "goTrash",
    labelKey: "shortcuts.items.goTrash",
    group: "navigation",
    key: "4",
    mod: true,
    global: true,
  },
  {
    id: "goSettings",
    labelKey: "shortcuts.items.goSettings",
    group: "navigation",
    key: ",",
    mod: true,
    global: true,
  },
  // View / DPI zoom
  {
    id: "zoomIn",
    labelKey: "shortcuts.items.zoomIn",
    group: "view",
    key: "+",
    aliases: ["="],
    codes: ["NumpadAdd"],
    mod: true,
    anyShift: true,
    global: true,
  },
  {
    id: "zoomOut",
    labelKey: "shortcuts.items.zoomOut",
    group: "view",
    key: "-",
    aliases: ["_"],
    codes: ["NumpadSubtract"],
    mod: true,
    anyShift: true,
    global: true,
  },
  {
    id: "zoomReset",
    labelKey: "shortcuts.items.zoomReset",
    group: "view",
    key: "0",
    codes: ["Numpad0"],
    mod: true,
    global: true,
  },
];

export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  return /mac/i.test(navigator.platform || navigator.userAgent);
}

export function isEditableEventTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (target.isContentEditable) return true;
  return target.closest("[contenteditable='true'], [role='textbox']") !== null;
}

export function matchesShortcut(event: KeyboardEvent, def: ShortcutDef): boolean {
  if (event.isComposing) return false;
  const modPressed = event.ctrlKey || event.metaKey;
  if (Boolean(def.mod) !== modPressed) return false;
  if (Boolean(def.alt) !== event.altKey) return false;
  if (!def.anyShift && Boolean(def.shift) !== event.shiftKey) return false;

  const pressed = event.key.toLowerCase();
  if (pressed === def.key.toLowerCase()) return true;
  if (def.aliases?.some((a) => a.toLowerCase() === pressed)) return true;
  if (def.codes?.includes(event.code)) return true;
  return false;
}

export function formatShortcutKeys(
  id: ShortcutId,
  mac: boolean = isMacPlatform()
): string[] {
  const def = SHORTCUTS.find((s) => s.id === id);
  if (!def) return [];
  const tokens: string[] = [];
  if (def.mod) tokens.push(mac ? "⌘" : "Ctrl");
  if (def.shift) tokens.push(mac ? "⇧" : "Shift");
  if (def.alt) tokens.push(mac ? "⌥" : "Alt");

  const keyDisplay =
    def.key === "Enter"
      ? "↵"
      : def.key === "Backspace"
        ? mac
          ? "⌫"
          : "Del"
        : def.key === "Escape"
          ? "Esc"
          : def.key.length === 1
            ? def.key.toUpperCase()
            : def.key;
  tokens.push(keyDisplay);
  return tokens;
}

export function formatShortcutLabel(
  id: ShortcutId,
  mac: boolean = isMacPlatform()
): string {
  const keys = formatShortcutKeys(id, mac);
  return mac ? keys.join("") : keys.join("+");
}

/**
 * Generates the next available sequential profile name (`Profile 1`, `Profile 2`, ...).
 */
export function nextProfileName(
  existingNames: readonly string[],
  prefix = "Profile"
): string {
  const taken = new Set(existingNames.map((n) => n.trim().toLowerCase()));
  for (let i = 1; i <= existingNames.length + 500; i += 1) {
    const candidate = `${prefix} ${i}`;
    if (!taken.has(candidate.toLowerCase())) {
      return candidate;
    }
  }
  return `${prefix} ${Date.now()}`;
}
