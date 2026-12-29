import { create } from "zustand";
import type {
  AppCloseRequested,
  AppError,
  AppTheme,
  EngineKind,
  KernelDownloadProgress,
  ProfileRuntimeStatus,
  ProxyCheckProgress,
} from "@/lib/bindings";
import {
  DEFAULT_AVATAR_SHAPE,
  DEFAULT_AVATAR_STYLE,
  isProfileAvatarShape,
  isProfileAvatarStyle,
  type ProfileAvatarShape,
  type ProfileAvatarStyle,
} from "@/lib/avatarCatalog";
import type { CfmAppError } from "@/lib/errors";
import type { MissingKernelErrorCode } from "@/lib/kernelReleases";
import { NAV_ORDER, tabDirection } from "@/lib/motion";
import {
  loadProfileTablePrefs,
  saveProfileTablePrefs,
  togglePinnedIds,
  upsertProfileTemplate,
  upsertSavedView,
  type ProfileColumnId,
  type ProfileTablePrefs,
  type ProfileTemplate,
  type SavedProfileView,
  type TableDensity,
} from "@/lib/tablePrefs";
import {
  applyThemeToDocument,
  getStoredTheme,
  getStoredThemePreset,
  type ThemePresetId,
} from "@/lib/theme";
import {
  applyUiScale,
  getStoredUiScale,
  normalizeUiScale,
} from "@/lib/uiScale";

export type NavView = "profiles" | "proxies" | "extensions" | "trash" | "settings";

export type ProfilesViewMode = "grid" | "list";
export type ProxiesViewMode = "grid" | "table";

export type SettingsSection =
  | "general"
  | "kernels"
  | "network"
  | "agents"
  | "vault"
  | "backups";

export type ProfileDrawerTab =
  | "basic"
  | "network"
  | "fingerprint"
  | "accounts"
  | "automation"
  | "extensions";

export type ProfileDrawerFocusField = "name" | "proxy" | null;

export interface ProfileDrawerState {
  open: boolean;
  mode: "create" | "edit";
  profileId: string | null;
  initialTab: ProfileDrawerTab;
  focusField: ProfileDrawerFocusField;
}

export interface ExportImportModalState {
  open: boolean;
  mode: "export" | "import";
  profileId: string | null;
  profileName: string | null;
}

export interface LaunchPreflightState {
  profileId: string;
  profileName: string;
  error: CfmAppError;
  canForceIgnore: boolean;
}

export interface MissingKernelPromptState {
  engine: EngineKind;
  profileId: string | null;
  profileName: string | null;
  errorCode: MissingKernelErrorCode;
  missingVersion: string | null;
  failedCount?: number;
}

export interface CrashedProfileNotice {
  profileId: string;
  profileName?: string;
  exitCode: number | null;
  error: AppError | null;
  timestamp: number;
}

export interface ProxyBatchCheckState {
  batchId: string;
  completed: number;
  total: number;
  inProgress: boolean;
}

export type ToastTone = "default" | "success" | "warning" | "danger";

export interface ToastInput {
  message: string;
  title?: string;
  tone?: ToastTone;
  durationMs?: number;
  actionLabel?: string;
  onAction?: () => void;
  tags?: readonly string[];
}

export interface ToastItem {
  id: string;
  message: string;
  title?: string;
  tone: ToastTone;
  durationMs: number;
  actionLabel?: string;
  onAction?: () => void;
  tags?: readonly string[];
}

export type SavePrefResult =
  | { ok: true }
  | { ok: false; reason: "empty" | "limit" };

export interface UiState {
  activeNav: NavView;
  navDirection: 1 | -1;
  activeSettingsSection: SettingsSection;
  activeKernelEngineTab: EngineKind;
  theme: AppTheme;
  themePreset: ThemePresetId;
  uiScale: number;
  sidebarExpanded: boolean;
  profilesViewMode: ProfilesViewMode;
  proxiesViewMode: ProxiesViewMode;
  profileAvatarStyle: ProfileAvatarStyle;
  profileAvatarShape: ProfileAvatarShape;
  profileTablePrefs: ProfileTablePrefs;
  commandPaletteOpen: boolean;
  shortcutsDialogOpen: boolean;
  flashingProfileIds: Record<string, number>;

  // Profile list filters
  selectedGroupId: string | null;
  selectedTagId: string | null;
  selectedEngineKind: EngineKind | null;
  searchQuery: string;

  // Drawers & Modals
  quickCreateOpen: boolean;
  profileDrawer: ProfileDrawerState;
  cookieModalProfileId: string | null;
  cookieModalProfileName: string | null;
  cloneModalProfileId: string | null;
  cloneModalProfileName: string | null;
  exportImportModal: ExportImportModalState;
  launchPreflight: LaunchPreflightState | null;
  missingKernelPrompt: MissingKernelPromptState | null;
  exitGuard: AppCloseRequested | null;

  // Live background event state
  kernelDownload: KernelDownloadProgress | null;
  kernelDownloadEngine: EngineKind | null;
  proxyBatchCheck: ProxyBatchCheckState | null;
  launchIssues: Record<string, CfmAppError>;
  setLaunchIssue: (id: string, issue: CfmAppError | null) => void;
  liveStatuses: Record<string, ProfileRuntimeStatus>;
  crashedProfile: CrashedProfileNotice | null;

  // Notifications & floating chrome coordination
  toasts: ToastItem[];
  bottomDockVisible: boolean;

  // Actions
  setActiveNav: (nav: NavView, settingsSection?: SettingsSection) => void;
  setActiveKernelEngineTab: (engine: EngineKind) => void;
  openSettingsSection: (
    section: SettingsSection,
    kernelTab?: EngineKind
  ) => void;
  setTheme: (theme: AppTheme, options?: { animate?: boolean; resetPreset?: boolean }) => void;
  setThemePreset: (preset: ThemePresetId, options?: { animate?: boolean }) => void;
  setUiScale: (scale: number) => void;
  setSidebarExpanded: (expanded: boolean) => void;
  toggleSidebarExpanded: () => void;
  setProfilesViewMode: (mode: ProfilesViewMode) => void;
  setProxiesViewMode: (mode: ProxiesViewMode) => void;
  setProfileAvatarStyle: (style: ProfileAvatarStyle) => void;
  setProfileAvatarShape: (shape: ProfileAvatarShape) => void;
  setProfileDensity: (density: TableDensity) => void;
  toggleProfileColumn: (col: ProfileColumnId) => void;
  resetProfileColumns: (columns: readonly ProfileColumnId[]) => void;
  toggleProfilePins: (ids: readonly string[]) => void;
  saveProfileView: (name: string) => SavePrefResult;
  applyProfileView: (view: SavedProfileView) => void;
  deleteProfileView: (id: string) => void;
  saveProfileTemplate: (
    tpl: Omit<ProfileTemplate, "id" | "createdAt">
  ) => SavePrefResult;
  deleteProfileTemplate: (id: string) => void;
  setCommandPaletteOpen: (open: boolean) => void;
  toggleCommandPalette: () => void;
  setShortcutsDialogOpen: (open: boolean) => void;
  toggleShortcutsDialog: () => void;
  flashProfiles: (ids: readonly string[]) => void;

  setSelectedGroupId: (groupId: string | null) => void;
  setSelectedTagId: (tagId: string | null) => void;
  setSelectedEngineKind: (engineKind: EngineKind | null) => void;
  setSearchQuery: (query: string) => void;
  clearProfileFilters: () => void;

  openQuickCreateModal: () => void;
  closeQuickCreateModal: () => void;
  openCreateProfileDrawer: (initialTab?: ProfileDrawerTab) => void;
  openEditProfileDrawer: (
    profileId: string,
    initialTab?: ProfileDrawerTab,
    focusField?: ProfileDrawerFocusField
  ) => void;
  closeProfileDrawer: () => void;

  openCookieModal: (profileId: string, profileName?: string | null) => void;
  closeCookieModal: () => void;

  openCloneModal: (profileId: string, profileName?: string | null) => void;
  closeCloneModal: () => void;

  openExportModal: (profileId: string, profileName?: string | null) => void;
  openImportModal: () => void;
  closeExportImportModal: () => void;

  openLaunchPreflight: (state: LaunchPreflightState) => void;
  closeLaunchPreflight: () => void;

  openMissingKernelPrompt: (prompt: MissingKernelPromptState) => void;
  closeMissingKernelPrompt: () => void;

  setExitGuard: (payload: AppCloseRequested | null) => void;
  setKernelDownload: (
    progress: KernelDownloadProgress | null,
    engine?: EngineKind | null
  ) => void;
  updateProxyBatchCheck: (progress: ProxyCheckProgress) => void;
  startProxyBatchCheck: (total: number) => void;
  clearProxyBatchCheck: () => void;

  setProfileLiveStatus: (
    profileId: string,
    status: ProfileRuntimeStatus
  ) => void;
  syncRunningProfileIds: (runningIds: readonly string[]) => void;
  setCrashedProfile: (notice: CrashedProfileNotice | null) => void;

  pushToast: (input: ToastInput) => string;
  setToastPaused: (id: string, reason: "pointer" | "focus", paused: boolean) => void;
  dismissToast: (id: string) => void;
  dismissToastsByTag: (tag: string) => void;
  clearToasts: () => void;
  setBottomDockVisible: (visible: boolean) => void;
}

const DEFAULT_PROFILE_DRAWER: ProfileDrawerState = {
  open: false,
  mode: "create",
  profileId: null,
  initialTab: "basic",
  focusField: null,
};

const DEFAULT_EXPORT_IMPORT_MODAL: ExportImportModalState = {
  open: false,
  mode: "export",
  profileId: null,
  profileName: null,
};

let toastSeq = 0;
interface ToastClock {
  timer?: ReturnType<typeof setTimeout>;
  remaining: number;
  started: number;
  pointer: boolean;
  focus: boolean;
}

const toastTimers = new Map<string, ToastClock>();

function clearToastTimer(id: string) {
  clearTimeout(toastTimers.get(id)?.timer);
  toastTimers.delete(id);
}

function resumeToast(id: string, clock: ToastClock, dismiss: (id: string) => void) {
  if (clock.pointer || clock.focus || clock.remaining <= 0) return;
  clock.started = performance.now();
  clock.timer = setTimeout(() => dismiss(id), clock.remaining);
}

const SIDEBAR_STORAGE_KEY = "cfm.sidebarExpanded";
const PROFILES_VIEW_MODE_KEY = "cfm.profilesViewMode";
const PROXIES_VIEW_MODE_KEY = "cfm.proxiesViewMode";
export const AVATAR_STYLE_STORAGE_KEY = "cfm.avatarStyle";
export const AVATAR_SHAPE_STORAGE_KEY = "cfm.avatarShape";

function getStoredAvatarStyle(): ProfileAvatarStyle {
  if (typeof window === "undefined") return DEFAULT_AVATAR_STYLE;
  try {
    const raw = window.localStorage.getItem(AVATAR_STYLE_STORAGE_KEY);
    if (isProfileAvatarStyle(raw)) return raw;
  } catch {
    // Ignore restricted storage environments.
  }
  return DEFAULT_AVATAR_STYLE;
}

function getStoredAvatarShape(): ProfileAvatarShape {
  if (typeof window === "undefined") return DEFAULT_AVATAR_SHAPE;
  try {
    const raw = window.localStorage.getItem(AVATAR_SHAPE_STORAGE_KEY);
    if (isProfileAvatarShape(raw)) return raw;
  } catch {
    // Ignore restricted storage environments.
  }
  return DEFAULT_AVATAR_SHAPE;
}

function getStoredViewMode<T extends string>(
  key: string,
  allowed: readonly T[],
  fallback: T
): T {
  if (typeof window === "undefined") return fallback;
  try {
    const raw = window.localStorage.getItem(key);
    if (raw && (allowed as readonly string[]).includes(raw)) {
      return raw as T;
    }
  } catch {
    // Ignore restricted storage environments.
  }
  return fallback;
}

function persistStorageValue(key: string, value: string) {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignore restricted storage environments.
  }
}

const flashTimers = new Map<string, ReturnType<typeof setTimeout>>();

function getStoredSidebarExpanded(): boolean {
  if (typeof window === "undefined") return true;
  try {
    const raw = window.localStorage.getItem(SIDEBAR_STORAGE_KEY);
    if (raw === "false") return false;
    if (raw === "true") return true;
    return true;
  } catch {
    return true;
  }
}

function persistSidebarExpanded(expanded: boolean) {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(SIDEBAR_STORAGE_KEY, expanded ? "true" : "false");
  } catch {
    // Ignore restricted storage environments.
  }
}

export const useUiStore = create<UiState>((set, get) => ({
  activeNav: "profiles",
  navDirection: 1,
  activeSettingsSection: "general",
  activeKernelEngineTab: "camoufox",
  theme: getStoredTheme(),
  themePreset: getStoredThemePreset(),
  uiScale: getStoredUiScale(),
  sidebarExpanded: getStoredSidebarExpanded(),
  profilesViewMode: getStoredViewMode(
    PROFILES_VIEW_MODE_KEY,
    ["grid", "list"] as const,
    "grid"
  ),
  proxiesViewMode: getStoredViewMode(
    PROXIES_VIEW_MODE_KEY,
    ["grid", "table"] as const,
    "grid"
  ),
  profileAvatarStyle: getStoredAvatarStyle(),
  profileAvatarShape: getStoredAvatarShape(),
  profileTablePrefs: loadProfileTablePrefs(),
  commandPaletteOpen: false,
  shortcutsDialogOpen: false,
  flashingProfileIds: {},

  selectedGroupId: null,
  selectedTagId: null,
  selectedEngineKind: null,
  searchQuery: "",

  quickCreateOpen: false,
  profileDrawer: DEFAULT_PROFILE_DRAWER,
  cookieModalProfileId: null,
  cookieModalProfileName: null,
  cloneModalProfileId: null,
  cloneModalProfileName: null,
  exportImportModal: DEFAULT_EXPORT_IMPORT_MODAL,
  launchPreflight: null,
  missingKernelPrompt: null,
  exitGuard: null,

  kernelDownload: null,
  kernelDownloadEngine: null,
  proxyBatchCheck: null,
  launchIssues: {},
  setLaunchIssue: (id, issue) => set((state) => {
    if (!issue && !state.launchIssues[id]) return state;
    const next = { ...state.launchIssues };
    if (issue) next[id] = issue;
    else delete next[id];
    return { launchIssues: next };
  }),
  liveStatuses: {},
  crashedProfile: null,

  toasts: [],
  bottomDockVisible: false,

  setActiveNav: (nav, settingsSection) =>
    set((state) => ({
      activeNav: nav,
      navDirection:
        nav === state.activeNav
          ? state.navDirection
          : tabDirection(NAV_ORDER, state.activeNav, nav),
      activeSettingsSection: settingsSection ?? state.activeSettingsSection,
    })),

  setActiveKernelEngineTab: (activeKernelEngineTab) =>
    set({ activeKernelEngineTab }),

  openSettingsSection: (section, kernelTab) =>
    set((state) => ({
      activeNav: "settings",
      navDirection:
        state.activeNav === "settings"
          ? state.navDirection
          : tabDirection(NAV_ORDER, state.activeNav, "settings"),
      activeSettingsSection: section,
      activeKernelEngineTab: kernelTab ?? state.activeKernelEngineTab,
    })),

  setTheme: (theme, options) => {
    const nextPreset = options?.resetPreset === false ? get().themePreset : "default";
    applyThemeToDocument(theme, nextPreset, { animate: options?.animate });
    set({ theme, themePreset: nextPreset });
  },

  setThemePreset: (preset, options) => {
    const currentTheme = get().theme;
    applyThemeToDocument(currentTheme, preset, { animate: options?.animate ?? true });
    set({ themePreset: preset });
  },

  setUiScale: (scale) => {
    const normalized = normalizeUiScale(scale);
    void applyUiScale(normalized);
    set({ uiScale: normalized });
  },

  setSidebarExpanded: (expanded) => {
    persistSidebarExpanded(expanded);
    set({ sidebarExpanded: expanded });
  },

  toggleSidebarExpanded: () => {
    const next = !get().sidebarExpanded;
    persistSidebarExpanded(next);
    set({ sidebarExpanded: next });
  },

  setProfilesViewMode: (mode) => {
    persistStorageValue(PROFILES_VIEW_MODE_KEY, mode);
    set({ profilesViewMode: mode });
  },

  setProxiesViewMode: (mode) => {
    persistStorageValue(PROXIES_VIEW_MODE_KEY, mode);
    set({ proxiesViewMode: mode });
  },

  setProfileAvatarStyle: (style) => {
    persistStorageValue(AVATAR_STYLE_STORAGE_KEY, style);
    set({ profileAvatarStyle: style });
  },

  setProfileAvatarShape: (shape) => {
    persistStorageValue(AVATAR_SHAPE_STORAGE_KEY, shape);
    set({ profileAvatarShape: shape });
  },

  setProfileDensity: (density) => {
    const next: ProfileTablePrefs = {
      ...get().profileTablePrefs,
      density,
    };
    saveProfileTablePrefs(next);
    set({ profileTablePrefs: next });
  },

  toggleProfileColumn: (col) => {
    const prev = get().profileTablePrefs;
    const hiddenColumns = prev.hiddenColumns.includes(col)
      ? prev.hiddenColumns.filter((item) => item !== col)
      : [...prev.hiddenColumns, col];
    const next: ProfileTablePrefs = { ...prev, hiddenColumns };
    saveProfileTablePrefs(next);
    set({ profileTablePrefs: next });
  },

  resetProfileColumns: (columns) => {
    const prev = get().profileTablePrefs;
    const next: ProfileTablePrefs = {
      ...prev,
      hiddenColumns: prev.hiddenColumns.filter((col) => !columns.includes(col)),
    };
    saveProfileTablePrefs(next);
    set({ profileTablePrefs: next });
  },

  toggleProfilePins: (ids) => {
    const prev = get().profileTablePrefs;
    const next: ProfileTablePrefs = {
      ...prev,
      pinnedIds: togglePinnedIds(prev.pinnedIds, ids),
    };
    saveProfileTablePrefs(next);
    set({ profileTablePrefs: next });
  },

  saveProfileView: (name) => {
    const state = get();
    const result = upsertSavedView(state.profileTablePrefs.views, {
      name,
      query: state.searchQuery.trim(),
      groupId: state.selectedGroupId,
      tagId: state.selectedTagId,
      engineKind: state.selectedEngineKind,
      hiddenColumns: [...state.profileTablePrefs.hiddenColumns],
    });
    if (!result.ok) {
      return { ok: false, reason: result.reason };
    }
    const next: ProfileTablePrefs = {
      ...state.profileTablePrefs,
      views: result.items,
    };
    saveProfileTablePrefs(next);
    set({ profileTablePrefs: next });
    return { ok: true };
  },

  applyProfileView: (view) => {
    const next: ProfileTablePrefs = {
      ...get().profileTablePrefs,
      hiddenColumns: [...view.hiddenColumns],
    };
    saveProfileTablePrefs(next);
    set({
      profileTablePrefs: next,
      searchQuery: view.query,
      selectedGroupId: view.groupId,
      selectedTagId: view.tagId,
      selectedEngineKind: view.engineKind,
      activeNav: "profiles",
    });
  },

  deleteProfileView: (id) => {
    const prev = get().profileTablePrefs;
    const next: ProfileTablePrefs = {
      ...prev,
      views: prev.views.filter((view) => view.id !== id),
    };
    saveProfileTablePrefs(next);
    set({ profileTablePrefs: next });
  },

  saveProfileTemplate: (tpl) => {
    const state = get();
    const result = upsertProfileTemplate(
      state.profileTablePrefs.templates,
      tpl
    );
    if (!result.ok) {
      return { ok: false, reason: result.reason };
    }
    const next: ProfileTablePrefs = {
      ...state.profileTablePrefs,
      templates: result.items,
    };
    saveProfileTablePrefs(next);
    set({ profileTablePrefs: next });
    return { ok: true };
  },

  deleteProfileTemplate: (id) => {
    const prev = get().profileTablePrefs;
    const next: ProfileTablePrefs = {
      ...prev,
      templates: prev.templates.filter((template) => template.id !== id),
    };
    saveProfileTablePrefs(next);
    set({ profileTablePrefs: next });
  },

  // Palette navigation can unmount either editor without going through its close prompt.
  setCommandPaletteOpen: (open) =>
    set((state) => ({ commandPaletteOpen: open && !state.profileDrawer.open && !state.quickCreateOpen })),

  toggleCommandPalette: () => get().setCommandPaletteOpen(!get().commandPaletteOpen),

  setShortcutsDialogOpen: (shortcutsDialogOpen) => set({ shortcutsDialogOpen }),

  toggleShortcutsDialog: () =>
    set((state) => ({ shortcutsDialogOpen: !state.shortcutsDialogOpen })),

  flashProfiles: (ids) => {
    if (ids.length === 0) return;
    const stamp = Date.now();
    set((state) => {
      const next = { ...state.flashingProfileIds };
      for (const id of ids) next[id] = stamp;
      return { flashingProfileIds: next };
    });
    for (const id of ids) {
      const prev = flashTimers.get(id);
      if (prev !== undefined) clearTimeout(prev);
      const timer = setTimeout(() => {
        flashTimers.delete(id);
        set((state) => {
          if (state.flashingProfileIds[id] !== stamp) return state;
          const next = { ...state.flashingProfileIds };
          delete next[id];
          return { flashingProfileIds: next };
        });
      }, 950);
      flashTimers.set(id, timer);
    }
  },

  setSelectedGroupId: (groupId) =>
    set({
      selectedGroupId: groupId,
      activeNav: "profiles",
    }),

  setSelectedTagId: (tagId) =>
    set({
      selectedTagId: tagId,
    }),

  setSelectedEngineKind: (engineKind) =>
    set({
      selectedEngineKind: engineKind,
    }),

  setSearchQuery: (query) =>
    set({
      searchQuery: query,
    }),

  clearProfileFilters: () =>
    set({
      selectedGroupId: null,
      selectedTagId: null,
      selectedEngineKind: null,
      searchQuery: "",
    }),

  openQuickCreateModal: () =>
    set({
      quickCreateOpen: true,
      commandPaletteOpen: false,
      profileDrawer: DEFAULT_PROFILE_DRAWER,
    }),

  closeQuickCreateModal: () =>
    set({
      quickCreateOpen: false,
    }),

  openCreateProfileDrawer: (initialTab = "basic") =>
    set({
      quickCreateOpen: false,
      commandPaletteOpen: false,
      profileDrawer: {
        open: true,
        mode: "create",
        profileId: null,
        initialTab,
        focusField: "name",
      },
    }),

  openEditProfileDrawer: (
    profileId,
    initialTab = "basic",
    focusField = null
  ) => {
    const resolvedTab: ProfileDrawerTab =
      initialTab === "basic" && focusField === "proxy"
        ? "network"
        : initialTab;
    set({
      quickCreateOpen: false,
      commandPaletteOpen: false,
      profileDrawer: {
        open: true,
        mode: "edit",
        profileId,
        initialTab: resolvedTab,
        focusField,
      },
    });
  },

  closeProfileDrawer: () =>
    set({
      profileDrawer: DEFAULT_PROFILE_DRAWER,
    }),

  openCookieModal: (profileId, profileName = null) =>
    set({
      cookieModalProfileId: profileId,
      cookieModalProfileName: profileName,
    }),

  closeCookieModal: () =>
    set({
      cookieModalProfileId: null,
      cookieModalProfileName: null,
    }),

  openCloneModal: (profileId, profileName = null) =>
    set({
      cloneModalProfileId: profileId,
      cloneModalProfileName: profileName,
    }),

  closeCloneModal: () =>
    set({
      cloneModalProfileId: null,
      cloneModalProfileName: null,
    }),

  openExportModal: (profileId, profileName = null) =>
    set({
      exportImportModal: {
        open: true,
        mode: "export",
        profileId,
        profileName,
      },
    }),

  openImportModal: () =>
    set({
      exportImportModal: {
        open: true,
        mode: "import",
        profileId: null,
        profileName: null,
      },
    }),

  closeExportImportModal: () =>
    set({
      exportImportModal: DEFAULT_EXPORT_IMPORT_MODAL,
    }),

  openLaunchPreflight: (launchPreflight) =>
    set({
      launchPreflight,
    }),

  closeLaunchPreflight: () =>
    set({
      launchPreflight: null,
    }),

  openMissingKernelPrompt: (missingKernelPrompt) =>
    set({
      missingKernelPrompt,
    }),

  closeMissingKernelPrompt: () =>
    set({
      missingKernelPrompt: null,
    }),

  setExitGuard: (exitGuard) => set({ exitGuard }),

  setKernelDownload: (kernelDownload, engine) =>
    set((state) => ({
      kernelDownload,
      kernelDownloadEngine:
        kernelDownload === null
          ? null
          : engine !== undefined
            ? engine
            : state.kernelDownloadEngine,
    })),

  startProxyBatchCheck: (total) =>
    set({
      proxyBatchCheck: {
        batchId: `pending-${Date.now()}`,
        completed: 0,
        total,
        inProgress: true,
      },
    }),

  updateProxyBatchCheck: (progress) =>
    set(() => {
      const done = progress.total > 0 && progress.completed >= progress.total;
      return {
        proxyBatchCheck: {
          batchId: progress.batch_id,
          completed: progress.completed,
          total: progress.total,
          inProgress: !done,
        },
      };
    }),

  clearProxyBatchCheck: () => set({ proxyBatchCheck: null }),

  setProfileLiveStatus: (profileId, status) =>
    set((state) => ({
      liveStatuses: {
        ...state.liveStatuses,
        [profileId]: status,
      },
    })),

  syncRunningProfileIds: (runningIds) =>
    set((state) => {
      const runningSet = new Set(runningIds);
      const next: Record<string, ProfileRuntimeStatus> = {};
      for (const [id, status] of Object.entries(state.liveStatuses)) {
        if (runningSet.has(id)) {
          next[id] = "running";
        } else if (
          status === "checking_proxy" ||
          status === "starting" ||
          status === "stopping" ||
          status === "crashed"
        ) {
          next[id] = status;
        }
      }
      for (const id of runningIds) {
        next[id] = "running";
      }
      return { liveStatuses: next };
    }),

  setCrashedProfile: (crashedProfile) => set({ crashedProfile }),

  pushToast: (input) => {
    const tone = input.tone ?? "default";
    const needsTime = tone === "danger" || (input.actionLabel && input.onAction);
    const durationMs = input.durationMs ?? (needsTime ? 5000 : 3000);
    const { toasts, dismissToast } = get();
    const existing = toasts.find(
      (item) => item.message === input.message && item.tone === tone
    );
    const id = existing?.id ?? `toast-${++toastSeq}`;
    const item: ToastItem = { ...input, id, tone, durationMs };
    const clock = toastTimers.get(id) ?? {
      pointer: false, focus: false, started: 0, remaining: 0,
    };
    clearToastTimer(id);
    clock.timer = undefined;
    clock.remaining = durationMs;
    toastTimers.set(id, clock);
    resumeToast(id, clock, dismissToast);
    if (!existing && toasts.length >= 5) clearToastTimer(toasts[0].id);
    set({
      toasts: existing
        ? toasts.map((entry) => entry.id === id ? item : entry)
        : [...toasts.slice(-4), item],
    });
    return id;
  },

  setToastPaused: (id, reason, paused) => {
    const clock = toastTimers.get(id);
    if (!clock || clock[reason] === paused) return;
    clock[reason] = paused;
    if (paused && clock.timer !== undefined) {
      clearTimeout(clock.timer);
      clock.timer = undefined;
      clock.remaining = Math.max(1, clock.remaining - (performance.now() - clock.started));
    } else if (!paused) {
      resumeToast(id, clock, get().dismissToast);
    }
  },

  dismissToast: (id) => {
    clearToastTimer(id);
    set((state) => ({
      toasts: state.toasts.filter((item) => item.id !== id),
    }));
  },

  dismissToastsByTag: (tag) => {
    const matchingIds = get()
      .toasts.filter((item) => item.tags?.includes(tag))
      .map((item) => item.id);
    if (matchingIds.length === 0) return;
    for (const id of matchingIds) {
      clearToastTimer(id);
    }
    const idSet = new Set(matchingIds);
    set((state) => ({
      toasts: state.toasts.filter((item) => !idSet.has(item.id)),
    }));
  },

  clearToasts: () => {
    for (const id of toastTimers.keys()) {
      clearToastTimer(id);
    }
    set({ toasts: [] });
  },

  setBottomDockVisible: (bottomDockVisible) => set({ bottomDockVisible }),
}));
